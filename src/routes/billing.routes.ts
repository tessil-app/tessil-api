// Billing routes — Polar checkout, customer portal, and webhook
// receiver. The webhook handler is the only thing that mutates
// `subscriptions` or `users.tier`; the public-facing endpoints just
// redirect the browser to Polar-hosted pages.

import { Elysia, t } from "elysia";
import { and, desc, eq, inArray, isNull } from "drizzle-orm";
import { nanoid } from "nanoid";
import { authPlugin } from "../auth/middleware";
import { findUserByEmail } from "../auth/users";
import { env } from "../config/env";
import type { PaidTier } from "../config/tiers";
import { db } from "../db";
import { errorSummary } from "../utils/errorSummary";
import { billingEvents, subscriptions, users, type Subscription } from "../db/schema";
import {
  createPortalSession,
  CheckoutUnavailableError,
  createCheckout,
  parseWebhook,
  WebhookVerificationError,
} from "../services/polar.service";

// Polar `subscription.status` values that map to "user is currently
// Pro". A subscription cancelled at period end stays `active` until the
// period runs out, so it keeps Pro caps until then.
const PRO_STATUSES = new Set(["active", "past_due", "trialing"]);
function tierFor(data: PolarSubscriptionData): "free" | PaidTier {
  if (!PRO_STATUSES.has(data.status)) return "free";
  const maxProducts = [env.POLAR_PRODUCT_ID_MAX_MONTHLY, env.POLAR_PRODUCT_ID_MAX_ANNUAL];
  return data.productId && maxProducts.includes(data.productId) ? "max" : "pro";
}

type Tx = Parameters<Parameters<typeof db.transaction>[0]>[0];

// The plan follows every subscription the account has, not only the one an
// event is about: an old one ending must not take away a newer one.
async function syncTier(tx: Tx, userId: string, data: PolarSubscriptionData): Promise<void> {
  const [live] = await tx
    .select({ polarSubscriptionId: subscriptions.polarSubscriptionId })
    .from(subscriptions)
    .where(
      and(
        eq(subscriptions.userId, userId),
        isNull(subscriptions.canceledAt),
        inArray(subscriptions.status, [...PRO_STATUSES]),
      ),
    )
    .limit(1);
  // Another live subscription already set the plan when its event came.
  if (live && live.polarSubscriptionId !== data.id) return;
  await tx
    .update(users)
    .set({ tier: live ? tierFor(data) : "free" })
    .where(eq(users.id, userId));
}

// `externalId` is the user ID we set at checkout — every subsequent
// webhook event replays it back, so we route inbound events to the
// right user row without a lookup table.
interface PolarSubscriptionData {
  id: string;
  status: string;
  currentPeriodEnd: Date | string;
  cancelAtPeriodEnd: boolean;
  /** Which product was bought; decides the plan. */
  productId?: string | null;
  customerId: string;
  /** Copied by Polar from the checkout we made; carries our user ID. */
  metadata?: Record<string, unknown> | null;
  customer: {
    id: string;
    externalId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
  };
}

// What is kept of an event: enough to see what happened, nothing about the buyer.
function auditPayload(event: { type: string; timestamp?: unknown; data?: unknown }): Record<string, unknown> {
  const d = (event.data ?? {}) as Record<string, unknown>;
  const kept: Record<string, unknown> = {};
  for (const key of ["id", "status", "currentPeriodEnd", "cancelAtPeriodEnd", "productId", "customerId"]) {
    if (d[key] !== undefined) kept[key] = d[key];
  }
  return { type: event.type, timestamp: event.timestamp ?? null, data: kept };
}

/** The key under which a checkout carries the buyer's account. See createCheckout. */
const USER_ID_METADATA = "tessil_user_id";

// Which account an event is for. Polar only links a customer to our user ID
// when it creates the customer at that checkout; someone who was already a
// customer there (a donor, an earlier purchase) comes back with no link.
// So, in order of how sure each is:
//   1. the ID we gave Polar for the customer
//   2. the account that already holds this subscription
//   3. the ID our checkout carried in its metadata
//   4. the account with the customer's email, if Polar has verified it
async function accountFor(data: PolarSubscriptionData): Promise<string | null> {
  if (data.customer.externalId) return data.customer.externalId;

  const [held] = await db
    .select({ userId: subscriptions.userId })
    .from(subscriptions)
    .where(eq(subscriptions.polarSubscriptionId, data.id));
  if (held) return held.userId;

  const carried = data.metadata?.[USER_ID_METADATA];
  if (typeof carried === "string" && carried.length > 0) return carried;

  if (data.customer.emailVerified === true && data.customer.email) {
    const user = await findUserByEmail(data.customer.email);
    if (user && !user.deletedAt) return user.id;
  }
  return null;
}

// When Polar says the event happened. A payload without a usable
// timestamp sorts as the oldest possible event, so it can create a
// subscription but can never overwrite state we already hold.
function eventTime(raw: unknown): Date {
  const parsed = raw instanceof Date ? raw : typeof raw === "string" ? new Date(raw) : null;
  return parsed && !Number.isNaN(parsed.getTime()) ? parsed : new Date(0);
}

interface HandlerResult {
  ok: boolean;
  reason?: string;
  subscriptionId?: string;
}

function toDate(value: Date | string): Date {
  return typeof value === "string" ? new Date(value) : value;
}

// Both handlers run in a transaction that first locks the user row, so
// two deliveries for the same user are applied one after the other and
// the subscription row and users.tier can never disagree. `updatedAt`
// holds the time of the newest event applied, on both paths.

// Single upsert path for every "subscription is currently in state X"
// event. `subscription.created`, `.updated`, `.active`, `.past_due`,
// `.canceled` and `.uncanceled` all funnel through here. `.canceled`
// only schedules the end: the customer keeps what they paid for until
// `.revoked` arrives, which routes through `applyTerminalCancel`, sets
// canceled_at and flips tier to 'free' regardless of status string.
async function applySubscriptionState(
  data: PolarSubscriptionData,
  eventAt: Date,
): Promise<HandlerResult> {
  const externalId = await accountFor(data);
  if (!externalId) {
    console.warn(`[billing] event for ${data.id} names no account we know, skipping`);
    return { ok: false, reason: "no external id" };
  }

  return db.transaction(async (tx) => {
    const [user] = await tx.select().from(users).where(eq(users.id, externalId)).for("update");
    if (!user) {
      console.warn(`[billing] event for ${data.id} references unknown user ${externalId}`);
      return { ok: false, reason: "user not found" };
    }

    const [existing] = await tx
      .select({
        id: subscriptions.id,
        updatedAt: subscriptions.updatedAt,
        canceledAt: subscriptions.canceledAt,
      })
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, data.id));

    // Deliveries can arrive late or be retried out of order. Anything
    // older than what we hold, and anything for a subscription that has
    // already ended, is dropped rather than allowed to hand the plan back.
    if (existing && (existing.canceledAt || eventAt < existing.updatedAt)) {
      return { ok: true, reason: "stale event ignored", subscriptionId: existing.id };
    }

    const periodEnd = toDate(data.currentPeriodEnd);
    let subscriptionId: string;
    if (existing) {
      await tx
        .update(subscriptions)
        .set({
          status: data.status,
          currentPeriodEnd: periodEnd,
          cancelAtPeriodEnd: data.cancelAtPeriodEnd,
          updatedAt: eventAt,
        })
        .where(eq(subscriptions.id, existing.id));
      subscriptionId = existing.id;
    } else {
      subscriptionId = nanoid();
      await tx.insert(subscriptions).values({
        id: subscriptionId,
        userId: user.id,
        polarSubscriptionId: data.id,
        status: data.status,
        currentPeriodEnd: periodEnd,
        cancelAtPeriodEnd: data.cancelAtPeriodEnd,
        createdAt: eventAt,
        updatedAt: eventAt,
      });
    }

    await syncTier(tx, user.id, data);
    // Set once, on first sight.
    if (!user.polarCustomerId) {
      await tx.update(users).set({ polarCustomerId: data.customerId }).where(eq(users.id, user.id));
    }

    return { ok: true, subscriptionId };
  });
}

// Terminal cancel: row is closed out, user drops to Free unless another
// subscription is live. Always
// applied, since nothing can follow it on the same subscription.
async function applyTerminalCancel(
  data: PolarSubscriptionData,
  eventAt: Date,
): Promise<HandlerResult> {
  const externalId = await accountFor(data);
  if (!externalId) {
    return { ok: false, reason: "no external id" };
  }

  // A cancel is always applied, so an unusable timestamp is recorded as now.
  const at = eventAt.getTime() === 0 ? new Date() : eventAt;

  return db.transaction(async (tx) => {
    await tx.select({ id: users.id }).from(users).where(eq(users.id, externalId)).for("update");

    const [existing] = await tx
      .select({ id: subscriptions.id, userId: subscriptions.userId })
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, data.id));

    if (!existing) {
      // Never saw the create event: insert a row in terminal state so
      // the audit trail isn't a gap. An unknown user fails the FK here,
      // which rolls back and lets Polar retry.
      const subscriptionId = nanoid();
      await tx.insert(subscriptions).values({
        id: subscriptionId,
        userId: externalId,
        polarSubscriptionId: data.id,
        status: data.status,
        currentPeriodEnd: toDate(data.currentPeriodEnd),
        cancelAtPeriodEnd: data.cancelAtPeriodEnd,
        createdAt: at,
        updatedAt: at,
        canceledAt: at,
      });
      await syncTier(tx, externalId, data);
      return { ok: true, subscriptionId };
    }

    await tx
      .update(subscriptions)
      .set({
        status: data.status,
        cancelAtPeriodEnd: data.cancelAtPeriodEnd,
        updatedAt: at,
        canceledAt: at,
      })
      .where(eq(subscriptions.id, existing.id));

    await syncTier(tx, existing.userId, data);
    return { ok: true, subscriptionId: existing.id };
  });
}

export const billingRoutes = new Elysia({ prefix: "/api/billing" })
  .use(authPlugin)

  // Subscription summary for the authenticated user. Returns the
  // live row when present, otherwise the most-recent terminal row
  // so the UI can still surface "ended on {date}". `subscription`
  // is null only for users who have never had a Subscription row.
  .get("/status", async ({ me, set }) => {
    if (!me) {
      set.status = 401;
      return { error: "Not authenticated" };
    }

    const [live] = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.userId, me.id))
      .orderBy(desc(subscriptions.updatedAt))
      .limit(1);

    return {
      tier: me.tier,
      subscription: live
        ? {
            status: live.status,
            currentPeriodEnd: live.currentPeriodEnd.toISOString(),
            cancelAtPeriodEnd: live.cancelAtPeriodEnd,
            canceledAt: live.canceledAt ? live.canceledAt.toISOString() : null,
          }
        : null,
    };
  })

  .post(
    "/checkout",
    async ({ me, body, set }) => {
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const cycle = body.cycle === "annual" ? "annual" : "monthly";
      // Pages from before there were two plans send no plan.
      const plan = body.plan === "max" ? "max" : "pro";
      try {
        const { url } = await createCheckout(me, plan, cycle);
        return { url };
      } catch (err) {
        if (err instanceof CheckoutUnavailableError) {
          set.status = 503;
          return { error: "This plan can't be bought yet.", code: "checkout_unavailable" };
        }
        console.error("[billing] checkout creation failed:", err);
        set.status = 500;
        return { error: "Checkout creation failed. Please try again." };
      }
    },
    {
      body: t.Object({
        cycle: t.Union([t.Literal("monthly"), t.Literal("annual")]),
        plan: t.Optional(t.Union([t.Literal("pro"), t.Literal("max")])),
      }),
    },
  )

  .post("/portal", async ({ me, set }) => {
    if (!me) {
      set.status = 401;
      return { error: "Not authenticated" };
    }
    if (!me.polarCustomerId) {
      set.status = 404;
      return { error: "No active billing relationship to manage." };
    }
    try {
      const { url } = await createPortalSession(me.polarCustomerId);
      return { url };
    } catch (err) {
      console.error("[billing] portal session creation failed:", err);
      set.status = 500;
      return { error: "Couldn't open the billing portal. Please try again." };
    }
  })

  // Public webhook receiver. Security is the HMAC signature verified
  // inside `parseWebhook`. `parse: 'text'` is required because the
  // raw bytes are what Polar signed — JSON-parsing would re-serialise
  // and break verification.
  .post("/webhook", async ({ body, request, set }) => {
      const rawBody = typeof body === "string" ? body : "";

      // Fetch normalises header names to lowercase.
      const headers: Record<string, string> = {};
      request.headers.forEach((value, key) => {
        headers[key] = value;
      });

      // Check webhook-id presence before signature verification so a
      // missing header returns a clear 400 rather than 401.
      const polarEventId = headers["webhook-id"] ?? "";
      if (!polarEventId) {
        set.status = 400;
        return { error: "Missing webhook-id header" };
      }

      let event: ReturnType<typeof parseWebhook>;
      try {
        event = parseWebhook(rawBody, headers);
      } catch (err) {
        if (err instanceof WebhookVerificationError) {
          set.status = 401;
          return { error: "Invalid signature" };
        }
        console.error("[billing] webhook parse error:", err);
        set.status = 400;
        return { error: "Malformed webhook payload" };
      }

      let eventRowId = nanoid();
      try {
        await db.insert(billingEvents).values({
          id: eventRowId,
          polarEventId,
          polarEventType: event.type,
          rawPayload: auditPayload(event),
        });
      } catch {
        // UNIQUE violation on polar_event_id: we have seen this delivery.
        // Only a delivery whose handler finished is a duplicate. One that
        // failed must run again, or a cancellation or refund that hit a
        // transient error would be acknowledged and never applied.
        const [seen] = await db
          .select({ id: billingEvents.id, processedAt: billingEvents.processedAt, error: billingEvents.error })
          .from(billingEvents)
          .where(eq(billingEvents.polarEventId, polarEventId));
        if (!seen) {
          set.status = 500;
          return { error: "Could not record the event" };
        }
        // One that was looked at and skipped (no account found for it) is
        // not done either: sent again, it gets another chance.
        if (seen.processedAt && !seen.error) {
          console.warn("[billing] duplicate webhook delivery, skipping:", event.type);
          return { ok: true, deduplicated: true };
        }
        eventRowId = seen.id;
      }

      // Unknown event types are audited but otherwise ignored, so
      // Polar doesn't retry them forever.
      let result: HandlerResult;
      try {
        switch (event.type) {
          case "subscription.created":
          case "subscription.active":
          case "subscription.updated":
          case "subscription.canceled":
          case "subscription.uncanceled":
          case "subscription.past_due":
            result = await applySubscriptionState(
              event.data as unknown as PolarSubscriptionData,
              eventTime((event as { timestamp?: unknown }).timestamp),
            );
            break;
          case "subscription.revoked":
            result = await applyTerminalCancel(
              event.data as unknown as PolarSubscriptionData,
              eventTime((event as { timestamp?: unknown }).timestamp),
            );
            break;
          default:
            result = { ok: true, reason: "ignored event type" };
        }
      } catch (err) {
        const message = errorSummary(err);
        await db
          .update(billingEvents)
          .set({ error: message })
          .where(eq(billingEvents.id, eventRowId));
        console.error(`[billing] handler for ${event.type} failed:`, err);
        // Return 500 so Polar retries.
        set.status = 500;
        return { error: "Handler failed" };
      }

      await db
        .update(billingEvents)
        .set({
          processedAt: new Date(),
          subscriptionId: result.subscriptionId ?? null,
          error: result.ok ? null : result.reason ?? "handler returned not-ok",
        })
        .where(eq(billingEvents.id, eventRowId));

      return { ok: result.ok };
    },
    {
      // Force Elysia to give us the body as a raw string regardless
      // of Content-Type. Polar sends `application/json`; the default
      // parser would re-serialise the parsed object before we ever
      // see the bytes, and the re-serialisation breaks the HMAC.
      parse: "text",
    },
  );
