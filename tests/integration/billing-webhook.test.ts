// Polar webhook integration per ADR-0006 / ADR-0007. Covers:
//
//   - HMAC signature verification (real crypto — payloads are signed
//     by `standardwebhooks`'s Webhook class with the same secret the
//     route handler verifies against, set in `tests/setup.ts`).
//   - Missing `webhook-id` header → 400.
//   - `subscription.created` → tier='pro', subscription row, sets
//     polar_customer_id on first sight.
//   - `subscription.canceled` → still Pro until the period ends.
//   - `subscription.revoked` → tier='free', canceledAt timestamp set.
//   - Idempotent delivery: same `webhook-id` twice → second is a no-op
//     via the billing_events UNIQUE constraint, no second mutation.
//   - Unknown externalCustomerId → handler returns ok=false but the
//     event is still audited (billing_events row exists with `error`).
//   - Auth gates on `POST /api/billing/checkout` and `/portal`.

import { afterAll, beforeAll, beforeEach, describe, expect, it, mock } from "bun:test";
import { eq } from "drizzle-orm";
import { Webhook, WebhookVerificationError } from "standardwebhooks";
import { createApp } from "../../src/app";
import { env } from "../../src/config/env";
import { db } from "../../src/db";
import { billingEvents, subscriptions, users } from "../../src/db/schema";
import { authedRequest, createAuthedUser, loadUser } from "../helpers/auth";
import { ensureMigrations, resetDb } from "../helpers/db";

const APP_URL = process.env.APP_URL!;
const WEBHOOK_SECRET = process.env.POLAR_WEBHOOK_SECRET!;

// Replace `parseWebhook` with a version that does real signature
// verification (so the security check is still tested end-to-end)
// but skips Polar's strict Zod parsing of every Subscription field.
// We're testing OUR handler logic — routing, idempotency, tier sync —
// not Polar's wire-format schema. The auth-gate tests for checkout
// and portal don't call the stubbed Polar functions so they keep
// working under this mock.
mock.module("../../src/services/polar.service", () => ({
  parseWebhook: (body: string, headers: Record<string, string>) => {
    const webhook = new Webhook(WEBHOOK_SECRET);
    webhook.verify(body, headers); // throws WebhookVerificationError on bad sig
    return JSON.parse(body);
  },
  WebhookVerificationError,
  CheckoutUnavailableError: class CheckoutUnavailableError extends Error {},
  createCheckout: async (_user: unknown, plan: string, cycle: string) => {
    if (plan === "max") {
      const { CheckoutUnavailableError } = await import("../../src/services/polar.service");
      throw new CheckoutUnavailableError("not configured");
    }
    return { url: `https://polar.test/checkout/${plan}/${cycle}`, checkoutId: "co_1" };
  },
  createPortalSession: async () => {
    throw new Error("createPortalSession not exercised in webhook tests");
  },
  cancelSubscriptionImmediately: async () => {
    throw new Error("cancelSubscriptionImmediately not exercised in webhook tests");
  },
}));

let app: ReturnType<typeof createApp>;

beforeAll(async () => {
  await ensureMigrations();
  app = createApp();
});

beforeEach(async () => {
  await resetDb();
});

afterAll(async () => {
  await resetDb();
});

interface SignedRequest {
  body: string;
  headers: Record<string, string>;
}

// Sign a payload with the test webhook secret. Uses the same library
// the production handler uses to verify, so a successful sign-here →
// verify-there is end-to-end proof of the wiring.
function signEvent(payload: object, msgId = `msg_${Math.random().toString(36).slice(2)}`): SignedRequest {
  const body = JSON.stringify(payload);
  const timestamp = new Date();
  const webhook = new Webhook(WEBHOOK_SECRET);
  const signature = webhook.sign(msgId, timestamp, body);
  return {
    body,
    headers: {
      "Content-Type": "application/json",
      "webhook-id": msgId,
      "webhook-timestamp": String(Math.floor(timestamp.getTime() / 1000)),
      "webhook-signature": signature,
    },
  };
}

// Test fixtures use camelCase because the mocked `parseWebhook`
// skips the SDK's snake_case→camelCase normalisation. The handler
// accesses fields by camelCase (matching its `PolarSubscriptionData`
// interface), so the mock returns what the handler expects to see.
function subscriptionCreatedPayload(opts: {
  subscriptionId: string;
  customerId: string;
  externalId: string | null;
  status?: string;
  cancelAtPeriodEnd?: boolean;
  currentPeriodEnd?: Date;
}) {
  return {
    type: "subscription.created",
    timestamp: new Date().toISOString(),
    data: {
      id: opts.subscriptionId,
      status: opts.status ?? "active",
      currentPeriodEnd: (
        opts.currentPeriodEnd ?? new Date(Date.now() + 30 * 24 * 3600 * 1000)
      ).toISOString(),
      cancelAtPeriodEnd: opts.cancelAtPeriodEnd ?? false,
      canceledAt: null,
      customerId: opts.customerId,
      customer: {
        id: opts.customerId,
        externalId: opts.externalId,
        email: "buyer@example.test",
      },
    },
  };
}

function subscriptionRevokedPayload(opts: {
  subscriptionId: string;
  customerId: string;
  externalId: string;
}) {
  const created = subscriptionCreatedPayload(opts);
  return {
    ...created,
    type: "subscription.revoked",
    data: {
      ...created.data,
      status: "canceled",
      canceledAt: new Date().toISOString(),
    },
  };
}

// ─── Signature verification ─────────────────────────────────────────────────

describe("POST /api/billing/webhook — signature verification", () => {
  it("401 on invalid signature", async () => {
    const payload = subscriptionCreatedPayload({
      subscriptionId: "sub_x",
      customerId: "cus_x",
      externalId: "user_x",
    });
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "webhook-id": "msg_invalid",
          "webhook-timestamp": String(Math.floor(Date.now() / 1000)),
          "webhook-signature": "v1,not_a_real_signature",
        },
        body: JSON.stringify(payload),
      }),
    );
    expect(res.status).toBe(401);
  });

  it("400 when webhook-id header is missing", async () => {
    const payload = subscriptionCreatedPayload({
      subscriptionId: "sub_x",
      customerId: "cus_x",
      externalId: "user_x",
    });
    const signed = signEvent(payload);
    delete signed.headers["webhook-id"];
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
    expect(res.status).toBe(400);
  });
});

// ─── subscription.created ────────────────────────────────────────────────────

describe("POST /api/billing/webhook — subscription.created", () => {
  it("sets users.tier='pro', users.polar_customer_id, and inserts subscriptions row", async () => {
    const { user } = await createAuthedUser();

    const signed = signEvent(
      subscriptionCreatedPayload({
        subscriptionId: "sub_abc",
        customerId: "cus_abc",
        externalId: user.id,
      }),
    );

    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
    expect(res.status).toBe(200);

    const [updated] = await db.select().from(users).where(eq(users.id, user.id));
    expect(updated.tier).toBe("pro");
    expect(updated.polarCustomerId).toBe("cus_abc");

    const [sub] = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, "sub_abc"));
    expect(sub.userId).toBe(user.id);
    expect(sub.status).toBe("active");
    expect(sub.cancelAtPeriodEnd).toBe(false);
    expect(sub.canceledAt).toBeNull();
  });

  it("audits the event in billing_events", async () => {
    const { user } = await createAuthedUser();
    const signed = signEvent(
      subscriptionCreatedPayload({
        subscriptionId: "sub_audit",
        customerId: "cus_audit",
        externalId: user.id,
      }),
      "msg_audit_1",
    );

    await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );

    const [row] = await db
      .select()
      .from(billingEvents)
      .where(eq(billingEvents.polarEventId, "msg_audit_1"));
    expect(row.polarEventType).toBe("subscription.created");
    expect(row.processedAt).not.toBeNull();
    expect(row.error).toBeNull();
    // Kept: what happened. Not kept: who bought.
    const kept = row.rawPayload as { type: string; data: Record<string, unknown> };
    expect(kept.type).toBe("subscription.created");
    expect(kept.data.id).toBe("sub_audit");
    expect(kept.data.customer).toBeUndefined();
    expect(JSON.stringify(kept)).not.toContain("@");
  });

  it("unknown externalId is audited but no user row mutates", async () => {
    const signed = signEvent(
      subscriptionCreatedPayload({
        subscriptionId: "sub_unknown",
        customerId: "cus_unknown",
        externalId: "user_never_existed",
      }),
      "msg_unknown_1",
    );

    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
    expect(res.status).toBe(200);

    const [row] = await db
      .select()
      .from(billingEvents)
      .where(eq(billingEvents.polarEventId, "msg_unknown_1"));
    expect(row.processedAt).not.toBeNull();
    expect(row.error).toContain("user not found");
  });
});

// ─── subscription.canceled ───────────────────────────────────────────────────

// Polar sends `canceled` when the customer schedules the end. The
// subscription stays active until the period runs out, then `revoked`.
describe("POST /api/billing/webhook: cancel at period end", () => {
  it("keeps Pro on canceled, restores on uncanceled, ends on revoked", async () => {
    const { user } = await createAuthedUser();
    const ids = { subscriptionId: "sub_period_end", customerId: "cus_period_end", externalId: user.id };
    const deliver = async (payload: object, id: string) => {
      const signed = signEvent(payload, id);
      const res = await app.handle(
        new Request(`${APP_URL}/api/billing/webhook`, {
          method: "POST",
          headers: signed.headers,
          body: signed.body,
        }),
      );
      expect(res.status).toBe(200);
    };
    const at = (offsetMs: number) => new Date(Date.now() + offsetMs).toISOString();
    const state = async () => {
      const [u] = await db.select().from(users).where(eq(users.id, user.id));
      const [sub] = await db
        .select()
        .from(subscriptions)
        .where(eq(subscriptions.polarSubscriptionId, ids.subscriptionId));
      return { tier: u.tier, sub };
    };

    const created = subscriptionCreatedPayload(ids);
    await deliver({ ...created, timestamp: at(0) }, "msg_pe_created");

    const scheduled = subscriptionCreatedPayload({ ...ids, cancelAtPeriodEnd: true });
    await deliver(
      { ...scheduled, type: "subscription.canceled", timestamp: at(1000) },
      "msg_pe_canceled",
    );
    let now = await state();
    expect(now.tier).toBe("pro");
    expect(now.sub.cancelAtPeriodEnd).toBe(true);
    expect(now.sub.canceledAt).toBeNull();

    await deliver(
      { ...created, type: "subscription.uncanceled", timestamp: at(2000) },
      "msg_pe_uncanceled",
    );
    now = await state();
    expect(now.tier).toBe("pro");
    expect(now.sub.cancelAtPeriodEnd).toBe(false);

    await deliver({ ...subscriptionRevokedPayload(ids), timestamp: at(3000) }, "msg_pe_revoked");
    now = await state();
    expect(now.tier).toBe("free");
    expect(now.sub.canceledAt).not.toBeNull();
  });
});

// ─── plan from product ───────────────────────────────────────────────────────

describe("POST /api/billing/webhook: which plan a subscription buys", () => {
  async function tierAfter(productId: string | undefined, subscriptionId: string) {
    const { user } = await createAuthedUser();
    const payload = subscriptionCreatedPayload({
      subscriptionId,
      customerId: `cus_${subscriptionId}`,
      externalId: user.id,
    });
    const signed = signEvent(
      { ...payload, data: { ...payload.data, productId } },
      `msg_${subscriptionId}`,
    );
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
    expect(res.status).toBe(200);
    const [row] = await db.select().from(users).where(eq(users.id, user.id));
    return row.tier;
  }

  it("puts the higher product on 'max' and anything else on 'pro'", async () => {
    const before = env.POLAR_PRODUCT_ID_MAX_MONTHLY;
    env.POLAR_PRODUCT_ID_MAX_MONTHLY = "prod_test_max";
    try {
      expect(await tierAfter("prod_test_max", "sub_plan_max")).toBe("max");
      expect(await tierAfter("prod_test_monthly", "sub_plan_pro")).toBe("pro");
      expect(await tierAfter(undefined, "sub_plan_none")).toBe("pro");
    } finally {
      env.POLAR_PRODUCT_ID_MAX_MONTHLY = before;
    }
  });

  it("does not treat a missing product as the higher plan when none is configured", async () => {
    expect(env.POLAR_PRODUCT_ID_MAX_MONTHLY).toBe("");
    expect(await tierAfter("", "sub_plan_blank")).toBe("pro");
  });
});

// ─── subscription.revoked ────────────────────────────────────────────────────

describe("POST /api/billing/webhook — subscription.revoked", () => {
  it("flips users.tier to 'free' and sets canceled_at on the subscription", async () => {
    const { user } = await createAuthedUser();

    // First create the subscription.
    const created = signEvent(
      subscriptionCreatedPayload({
        subscriptionId: "sub_to_cancel",
        customerId: "cus_to_cancel",
        externalId: user.id,
      }),
      "msg_created_2",
    );
    await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: created.headers,
        body: created.body,
      }),
    );

    // Then cancel it.
    const canceled = signEvent(
      subscriptionRevokedPayload({
        subscriptionId: "sub_to_cancel",
        customerId: "cus_to_cancel",
        externalId: user.id,
      }),
      "msg_canceled_2",
    );
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: canceled.headers,
        body: canceled.body,
      }),
    );
    expect(res.status).toBe(200);

    const [updatedUser] = await db.select().from(users).where(eq(users.id, user.id));
    expect(updatedUser.tier).toBe("free");

    const [sub] = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, "sub_to_cancel"));
    expect(sub.status).toBe("canceled");
    expect(sub.canceledAt).not.toBeNull();
  });
});

// ─── Idempotency ─────────────────────────────────────────────────────────────

describe("POST /api/billing/webhook — idempotent delivery", () => {
  it("second delivery of the same webhook-id is a no-op", async () => {
    const { user } = await createAuthedUser();
    const signed = signEvent(
      subscriptionCreatedPayload({
        subscriptionId: "sub_dup",
        customerId: "cus_dup",
        externalId: user.id,
      }),
      "msg_dup_3",
    );

    const first = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as { ok: boolean; deduplicated?: boolean };
    expect(firstBody.deduplicated).toBeUndefined();

    const second = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
    expect(second.status).toBe(200);
    const secondBody = (await second.json()) as { ok: boolean; deduplicated?: boolean };
    expect(secondBody.deduplicated).toBe(true);

    // Only one subscription row should exist for that polar_subscription_id
    // (the UNIQUE on polar_subscription_id catches it anyway, but the
    // billing_events dedup keeps us from even reaching the handler).
    const rows = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, "sub_dup"));
    expect(rows).toHaveLength(1);

    // And only one billing_events row.
    const eventRows = await db
      .select()
      .from(billingEvents)
      .where(eq(billingEvents.polarEventId, "msg_dup_3"));
    expect(eventRows).toHaveLength(1);
  });
});

describe("POST /api/billing/webhook — retry after a failed delivery", () => {
  it("re-runs a delivery whose handler failed instead of deduplicating it", async () => {
    // A cancel for a user that does not exist yet violates the FK on
    // subscriptions.user_id, so the handler throws on the first delivery.
    const userId = "retry-user-0000000001";
    const signed = signEvent(
      subscriptionRevokedPayload({
        subscriptionId: "sub_retry",
        customerId: "cus_retry",
        externalId: userId,
      }),
      "msg_retry_1",
    );
    const deliver = () =>
      app.handle(
        new Request(`${APP_URL}/api/billing/webhook`, {
          method: "POST",
          headers: signed.headers,
          body: signed.body,
        }),
      );

    const first = await deliver();
    expect(first.status).toBe(500);
    const [failed] = await db
      .select()
      .from(billingEvents)
      .where(eq(billingEvents.polarEventId, "msg_retry_1"));
    expect(failed?.processedAt).toBeNull();
    expect(failed?.error).not.toBeNull();

    // The transient cause clears; Polar redelivers with the same webhook-id.
    await db.insert(users).values({ id: userId, email: "retry@tessil.test", tier: "pro" });
    const second = await deliver();
    expect(second.status).toBe(200);
    const body = (await second.json()) as { ok: boolean; deduplicated?: boolean };
    expect(body.deduplicated).toBeUndefined();

    const [user] = await db.select().from(users).where(eq(users.id, userId));
    expect(user?.tier).toBe("free");
    const eventRows = await db
      .select()
      .from(billingEvents)
      .where(eq(billingEvents.polarEventId, "msg_retry_1"));
    expect(eventRows).toHaveLength(1);
    expect(eventRows[0]?.processedAt).not.toBeNull();
    expect(eventRows[0]?.error).toBeNull();

    // Once it has been applied, a further delivery is a true duplicate.
    const third = await deliver();
    expect(((await third.json()) as { deduplicated?: boolean }).deduplicated).toBe(true);
  });
});

describe("POST /api/billing/webhook — stale events", () => {
  const send = (payload: object, id: string) => {
    const signed = signEvent(payload, id);
    return app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, {
        method: "POST",
        headers: signed.headers,
        body: signed.body,
      }),
    );
  };

  it("an old 'active' delivered after the cancel does not hand the plan back", async () => {
    const { user } = await createAuthedUser();
    const ids = { subscriptionId: "sub_stale", customerId: "cus_stale", externalId: user.id };
    const t0 = new Date(Date.now() - 60_000).toISOString();
    const t1 = new Date(Date.now() - 30_000).toISOString();

    await send({ ...subscriptionCreatedPayload(ids), timestamp: t0 }, "msg_stale_created");
    await send({ ...subscriptionRevokedPayload(ids), timestamp: t1 }, "msg_stale_canceled");

    // Same moment as the original, arriving last.
    const late = await send(
      { ...subscriptionCreatedPayload(ids), type: "subscription.active", timestamp: t0 },
      "msg_stale_late",
    );
    expect(late.status).toBe(200);

    const [after] = await db.select().from(users).where(eq(users.id, user.id));
    expect(after?.tier).toBe("free");
    const [sub] = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, "sub_stale"));
    expect(sub?.status).toBe("canceled");
  });

  it("a cancel and a late 'active' delivered at the same moment end as cancelled", async () => {
    for (let round = 0; round < 5; round++) {
      const { user } = await createAuthedUser();
      const ids = {
        subscriptionId: `sub_race_${round}`,
        customerId: `cus_race_${round}`,
        externalId: user.id,
      };
      const t0 = new Date(Date.now() - 60_000).toISOString();
      const t1 = new Date(Date.now() - 30_000).toISOString();
      await send({ ...subscriptionCreatedPayload(ids), timestamp: t0 }, `msg_race_c_${round}`);

      await Promise.all([
        send({ ...subscriptionRevokedPayload(ids), timestamp: t1 }, `msg_race_x_${round}`),
        send(
          { ...subscriptionCreatedPayload(ids), type: "subscription.active", timestamp: t0 },
          `msg_race_a_${round}`,
        ),
      ]);

      const [after] = await db.select().from(users).where(eq(users.id, user.id));
      expect(after?.tier).toBe("free");
    }
  });

  it("an older update does not overwrite a newer one", async () => {
    const { user } = await createAuthedUser();
    const ids = { subscriptionId: "sub_order", customerId: "cus_order", externalId: user.id };
    const older = new Date(Date.now() - 60_000).toISOString();
    const newer = new Date(Date.now() - 10_000).toISOString();

    await send(
      { ...subscriptionCreatedPayload({ ...ids, cancelAtPeriodEnd: true }), type: "subscription.updated", timestamp: newer },
      "msg_order_new",
    );
    await send(
      { ...subscriptionCreatedPayload({ ...ids, cancelAtPeriodEnd: false }), type: "subscription.updated", timestamp: older },
      "msg_order_old",
    );

    const [sub] = await db
      .select()
      .from(subscriptions)
      .where(eq(subscriptions.polarSubscriptionId, "sub_order"));
    expect(sub?.cancelAtPeriodEnd).toBe(true);
  });
});

// ─── Auth gates on checkout + portal ─────────────────────────────────────────

describe("POST /api/billing/checkout — auth gate", () => {
  it("401 when not authenticated", async () => {
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/checkout`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: APP_URL },
        body: JSON.stringify({ cycle: "monthly" }),
      }),
    );
    expect(res.status).toBe(401);
  });
});

describe("POST /api/billing/checkout: which plan", () => {
  const start = async (body: Record<string, unknown>) => {
    const { cookie } = await createAuthedUser();
    return app.handle(
      authedRequest(cookie, `${APP_URL}/api/billing/checkout`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }),
    );
  };

  it("defaults to the first paid plan, as pages from before two plans expect", async () => {
    const res = await start({ cycle: "annual" });
    expect(res.status).toBe(200);
    expect(((await res.json()) as { url: string }).url).toEndWith("/pro/annual");
  });

  it("says so when a plan cannot be bought yet", async () => {
    const res = await start({ cycle: "monthly", plan: "max" });
    expect(res.status).toBe(503);
    expect(((await res.json()) as { code: string }).code).toBe("checkout_unavailable");
  });

  it("refuses a plan that does not exist", async () => {
    expect((await start({ cycle: "monthly", plan: "ultra" })).status).toBe(400);
  });
});

describe("POST /api/billing/portal — auth + customer gate", () => {
  it("401 when not authenticated", async () => {
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/portal`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: APP_URL },
      }),
    );
    expect(res.status).toBe(401);
  });

  it("404 when user has no polar_customer_id", async () => {
    const { cookie } = await createAuthedUser();
    const res = await app.handle(
      authedRequest(cookie, `${APP_URL}/api/billing/portal`, { method: "POST" }),
    );
    expect(res.status).toBe(404);
  });
});

describe("POST /api/billing/webhook: a customer Polar knew before", () => {
  // Polar links a customer to our user ID only when it creates the customer
  // at our checkout. Someone it already knew comes back without that link.
  const send = (payload: object) => {
    const signed = signEvent(payload);
    return app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, { method: "POST", headers: signed.headers, body: signed.body }),
    );
  };
  function unlinked(subscriptionId: string, customer: object, extra: object = {}) {
    const base = subscriptionCreatedPayload({ subscriptionId, customerId: `cus_${subscriptionId}`, externalId: null });
    return { ...base, data: { ...base.data, ...extra, customer: { ...base.data.customer, ...customer } } };
  }
  const tierOf = async (id: string) => (await db.select().from(users).where(eq(users.id, id)))[0].tier;

  it("finds the account in what our checkout carried", async () => {
    const { user } = await createAuthedUser();
    const res = await send(unlinked("sub_meta", { email: "someone-else@example.test" }, { metadata: { tessil_user_id: user.id } }));
    expect(res.status).toBe(200);
    expect(await tierOf(user.id)).toBe("pro");
    const [row] = await db.select().from(subscriptions).where(eq(subscriptions.userId, user.id));
    expect(row.polarSubscriptionId).toBe("sub_meta");
    const [updated] = await db.select().from(users).where(eq(users.id, user.id));
    expect(updated.polarCustomerId).toBe("cus_sub_meta");
  });

  it("finds the account by the customer's email when Polar has verified it", async () => {
    const { user } = await createAuthedUser("donor@example.test");
    expect((await send(unlinked("sub_mail", { email: "Donor@Example.test", emailVerified: true }))).status).toBe(200);
    expect(await tierOf(user.id)).toBe("pro");
  });

  it("does not go by an email Polar has not verified, or one no account has", async () => {
    const { user } = await createAuthedUser("careful@example.test");
    await send(unlinked("sub_unverified", { email: "careful@example.test", emailVerified: false }));
    await send(unlinked("sub_nobody", { email: "nobody@example.test", emailVerified: true }));
    expect(await tierOf(user.id)).toBe("free");
    expect(await db.select().from(subscriptions)).toHaveLength(0);
    const events = await db.select().from(billingEvents);
    expect(events.map((e) => e.error)).toEqual(["no external id", "no external id"]);
  });

  it("keeps later events on the account that holds the subscription", async () => {
    const { user } = await createAuthedUser("holder@example.test");
    await send(unlinked("sub_held", { email: "holder@example.test", emailVerified: true }));
    expect(await tierOf(user.id)).toBe("pro");
    // The end of the plan arrives with no link and no email to go by.
    const revoked = subscriptionRevokedPayload({ subscriptionId: "sub_held", customerId: "cus_sub_held", externalId: user.id });
    const res = await send({
      ...revoked,
      timestamp: new Date(Date.now() + 5000).toISOString(),
      data: { ...revoked.data, customer: { id: "cus_sub_held", externalId: null } },
    });
    expect(res.status).toBe(200);
    expect(await tierOf(user.id)).toBe("free");
  });

  it("applies a skipped delivery when the same one is sent again", async () => {
    // First time nobody has this email; the event is recorded and skipped.
    const payload = unlinked("sub_again", { email: "later@example.test", emailVerified: true });
    const signed = signEvent(payload, "msg_sent_twice");
    const deliver = () =>
      app.handle(new Request(`${APP_URL}/api/billing/webhook`, { method: "POST", headers: signed.headers, body: signed.body }));
    expect((await deliver()).status).toBe(200);
    expect(await db.select().from(subscriptions)).toHaveLength(0);

    const { user } = await createAuthedUser("later@example.test");
    expect((await deliver()).status).toBe(200);
    expect(await tierOf(user.id)).toBe("pro");
    const events = await db.select().from(billingEvents);
    expect(events).toHaveLength(1);
    expect(events[0].error).toBeNull();
    // And once applied, a third copy is a duplicate.
    expect(await (await deliver()).json()).toMatchObject({ deduplicated: true });
  });
});

describe("POST /api/billing/webhook, several subscriptions on one account", () => {
  const ids = (n: string, externalId: string) => ({ subscriptionId: `sub_${n}`, customerId: "cus_many", externalId });
  const deliver = async (payload: object) => {
    const signed = signEvent(payload);
    const res = await app.handle(
      new Request(`${APP_URL}/api/billing/webhook`, { method: "POST", headers: signed.headers, body: signed.body }),
    );
    expect(res.status).toBeLessThan(300);
  };

  it("keeps the plan when an old or unpaid subscription reports in", async () => {
    const { user } = await createAuthedUser();
    await deliver(subscriptionCreatedPayload({ ...ids("old", user.id), status: "canceled" }));
    await deliver(subscriptionCreatedPayload(ids("new", user.id)));
    expect((await loadUser(user.id))?.tier).toBe("pro");

    await deliver(subscriptionRevokedPayload(ids("old", user.id)));
    expect((await loadUser(user.id))?.tier).toBe("pro");
    await deliver(subscriptionCreatedPayload({ ...ids("try", user.id), status: "incomplete" }));
    expect((await loadUser(user.id))?.tier).toBe("pro");

    await deliver(subscriptionRevokedPayload(ids("new", user.id)));
    expect((await loadUser(user.id))?.tier).toBe("free");
  });
});
