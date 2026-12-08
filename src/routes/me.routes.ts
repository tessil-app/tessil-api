// User-scoped endpoints. All routes require an authenticated session;
// non-owner access to owned resources returns 404 (not 403) to avoid
// an existence oracle.

import { Elysia, t } from "elysia";
import { eq } from "drizzle-orm";
import { db } from "../db";
import { users } from "../db/schema";
import { authPlugin } from "../auth/middleware";
import { ipContextPlugin } from "../auth/ipContextPlugin";
import { logAuthEvent } from "../auth/events";
import { buildAccountExport, eraseAccount } from "../auth/users";
import { SESSION_COOKIE_NAME, SESSION_COOKIE_OPTIONS } from "../auth/sessions";
import { normaliseEmail } from "../auth/tokens";
import { getPresignedDownloadUrl } from "../services/r2.service";
import { ADD_TOKEN_BYTES, createAddition, getOwnedLiveFile, getCompletedValidTransfer, hashAddToken, getFileMetadataForOwnedTransfer, getStoredBytes, listTransfersForUser, setOwnedTransferAdding, setOwnedTransferTitle, softDeleteOwnedTransfer, softDeleteOwnedTransfers, deleteOwnedTransferFile } from "../services/file.service";
import { mailLocale, sendAccountDeletedNotification } from "../services/email.service";
import {
  checkRateLimit,
  peekRateLimit,
  peekVolumeLimit,
  portalIntakeVolume,
  rateLimiters,
} from "../services/ratelimit.service";
import { resolveCaps } from "../config/tiers";
import {
  ENCRYPTED_TITLE_IV_LENGTH,
  ENCRYPTED_TITLE_MAX_LENGTH,
  validateEncryptedTitle,
} from "../utils/encryptedTitle";

const NANOID_PATTERN = /^[A-Za-z0-9_-]{21}$/;
const DEFAULT_PAGE_SIZE = 20;
const MAX_PAGE_SIZE = 50;

/** Languages an account can choose. Mirrors LOCALES in the web app. */
export const ACCOUNT_LOCALES = ["en", "nl"] as const;

export const meRoutes = new Elysia({ prefix: "/api/me" })
  .use(authPlugin)
  .use(ipContextPlugin)

  // The account's language. null clears the choice.
  .put(
    "/locale",
    async ({ me, body, originRejected, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      await db.update(users).set({ locale: body.locale }).where(eq(users.id, me.id));
      return { locale: body.locale };
    },
    {
      body: t.Object({
        locale: t.Union([...ACCOUNT_LOCALES.map((l) => t.Literal(l)), t.Null()]),
      }),
    },
  )

  // Current usage against the authenticated user's tier caps. Reads
  // the rate-limit counters without consuming a slot.
  .get("/usage", async ({ me, set }) => {
    if (!me) {
      set.status = 401;
      return { error: "Not authenticated" };
    }

    const caps = resolveCaps(me);

    const dailyConfig = {
      ...rateLimiters.dailyTransfers,
      maxRequests: caps.dailyTransferCount,
    };
    const monthlyConfig = {
      ...rateLimiters.monthlyUploadVolume,
      maxBytes: caps.monthlyVolumeBytes,
      increment: 0,
    };

    const [daily, monthly, intake, storedBytes] = await Promise.all([
      peekRateLimit(me.id, dailyConfig),
      peekVolumeLimit(me.id, monthlyConfig),
      caps.maxPortals > 0 ? peekVolumeLimit(me.id, portalIntakeVolume(caps.monthlyVolumeBytes, 0)) : null,
      caps.storageBytes === null ? null : getStoredBytes(me.id),
    ]);

    const now = Date.now();
    return {
      tier: me.tier,
      // NULL on plans without a storage quota.
      storage:
        caps.storageBytes === null || storedBytes === null
          ? null
          : { usedBytes: storedBytes, quotaBytes: caps.storageBytes },
      // NULL on plans without portals.
      portalVolume:
        intake === null
          ? null
          : {
              usedBytes: intake.usedBytes,
              capBytes: caps.monthlyVolumeBytes,
              resetAt: new Date(now + intake.resetIn * 1000).toISOString(),
            },
      monthlyVolume: {
        usedBytes: monthly.usedBytes,
        capBytes: caps.monthlyVolumeBytes,
        resetAt: new Date(now + monthly.resetIn * 1000).toISOString(),
      },
      dailyTransfers: {
        used: daily.used,
        cap: caps.dailyTransferCount,
        resetAt: new Date(now + daily.resetIn * 1000).toISOString(),
      },
      caps: {
        maxFileSize: caps.maxFileSize,
        maxTransferSize: caps.maxTransferSize,
        allowedExpiryHours: [...caps.allowedExpiryHours],
      },
    };
  })

  .get(
    "/transfers",
    async ({ me, query, set }) => {
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }

      const listLimit = await checkRateLimit(me.id, rateLimiters.meTransfersList);
      if (!listLimit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(listLimit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }

      const limit = Math.min(
        Math.max(Number(query.limit) || DEFAULT_PAGE_SIZE, 1),
        MAX_PAGE_SIZE,
      );

      let cursor: Date | null = null;
      if (typeof query.cursor === "string" && query.cursor.length > 0) {
        const parsed = new Date(query.cursor);
        if (Number.isNaN(parsed.getTime())) {
          set.status = 400;
          return { error: "Invalid cursor" };
        }
        cursor = parsed;
      }

      const rows = await listTransfersForUser(me.id, cursor, limit);
      const nextCursor = rows.length === limit ? rows[rows.length - 1].createdAt.toISOString() : null;

      return { transfers: rows, nextCursor };
    },
    {
      query: t.Object({
        cursor: t.Optional(t.String({ maxLength: 64 })),
        limit: t.Optional(t.String({ maxLength: 4 })),
      }),
    },
  )

  // One transfer, as the list gives it. For the transfer's own page.
  .get(
    "/transfers/:id",
    async ({ me, params, set }) => {
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const listLimit = await checkRateLimit(me.id, rateLimiters.meTransfersList);
      if (!listLimit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(listLimit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }
      const [transfer] = NANOID_PATTERN.test(params.id)
        ? await listTransfersForUser(me.id, null, 1, undefined, params.id)
        : [];
      if (!transfer) {
        set.status = 404;
        return { error: "Not found" };
      }
      return { transfer };
    },
    { params: t.Object({ id: t.String() }) },
  )

  // Per-file metadata for an owned transfer (encrypted filename + IV +
  // size + mime). Used by the dashboard to decrypt filenames after the
  // vault key has unwrapped K_transfer client-side. Not-owned /
  // not-found both collapse to 404.
  .get(
    "/transfers/:id/files",
    async ({ me, params, set }) => {
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const listLimit = await checkRateLimit(me.id, rateLimiters.meTransfersList);
      if (!listLimit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(listLimit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }

      if (!NANOID_PATTERN.test(params.id)) {
        set.status = 404;
        return { error: "Not found" };
      }

      const files = await getFileMetadataForOwnedTransfer(me.id, params.id);
      if (files === null) {
        set.status = 404;
        return { error: "Not found" };
      }

      return { files };
    },
    {
      params: t.Object({ id: t.String({ minLength: 21, maxLength: 21 }) }),
    },
  )

  // Owner-only title rewrite. The title is encrypted client-side
  // under the transfer's fragment key; the server only persists the
  // opaque ciphertext + IV. `null` for both fields clears the title;
  // both-or-neither is enforced. Non-owner / not-found /
  // soft-deleted collapse to 404.
  .put(
    "/transfers/:id/title",
    async ({ me, params, body, originRejected, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }

      const limit = await checkRateLimit(me.id, rateLimiters.meTransferTitle);
      if (!limit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(limit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }

      if (!NANOID_PATTERN.test(params.id)) {
        set.status = 404;
        return { error: "Not found" };
      }

      const result = validateEncryptedTitle(body?.encryptedTitle, body?.encryptedTitleIv, {
        allowNullToClear: true,
      });
      if (!result.ok) {
        set.status = 400;
        return { error: result.error };
      }

      const ok = await setOwnedTransferTitle(
        me.id,
        params.id,
        result.value?.encryptedTitle ?? null,
        result.value?.encryptedTitleIv ?? null,
      );
      if (!ok) {
        set.status = 404;
        return { error: "Not found" };
      }

      set.status = 204;
      return null;
    },
    {
      body: t.Object({
        encryptedTitle: t.Union([
          t.String({ maxLength: ENCRYPTED_TITLE_MAX_LENGTH }),
          t.Null(),
        ]),
        encryptedTitleIv: t.Union([
          t.String({ maxLength: ENCRYPTED_TITLE_IV_LENGTH }),
          t.Null(),
        ]),
      }),
    },
  )

  .delete(
    "/transfers/:id",
    async ({ me, params, ipContext, originRejected, request, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }

      const deleteLimit = await checkRateLimit(me.id, rateLimiters.meTransfersDelete);
      if (!deleteLimit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(deleteLimit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }

      const id = params.id;
      if (!NANOID_PATTERN.test(id)) {
        set.status = 404;
        return { error: "Not found" };
      }

      const ok = await softDeleteOwnedTransfer(me.id, id);
      if (!ok) {
        // Not found, not owned, or already deleted — all collapse to 404.
        set.status = 404;
        return { error: "Not found" };
      }

      await logAuthEvent({
        eventType: "transfer_deleted",
        userId: me.id,
        email: me.email,
        ipContext,
        userAgent: request.headers.get("user-agent"),
      });

      set.status = 204;
      return null;
    },
  )

  // Several transfers at once, for the list's "delete selected".
  .post(
    "/transfers/delete",
    async ({ me, body, ipContext, originRejected, request, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const deleteLimit = await checkRateLimit(me.id, rateLimiters.meTransfersDelete);
      if (!deleteLimit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(deleteLimit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }
      const ids = [...new Set(body.ids)].filter((id) => NANOID_PATTERN.test(id));
      // IDs that are not theirs or already gone are left out, not reported.
      const deleted = await softDeleteOwnedTransfers(me.id, ids);
      for (const _ of deleted) {
        await logAuthEvent({
          eventType: "transfer_deleted",
          userId: me.id,
          email: me.email,
          ipContext,
          userAgent: request.headers.get("user-agent"),
        });
      }
      return { deleted };
    },
    {
      body: t.Object({ ids: t.Array(t.String({ maxLength: 21 }), { minItems: 1, maxItems: 50 }) }),
    },
  )

  // Lets people with the link add files (a token), or stops that (null),
  // and sets whether the owner is emailed when they do.
  .put(
    "/transfers/:id/adding",
    async ({ me, params, body, originRejected, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const limit = await checkRateLimit(me.id, rateLimiters.meTransferTitle);
      if (!limit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(limit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }
      if (!NANOID_PATTERN.test(params.id)) {
        set.status = 404;
        return { error: "Not found" };
      }
      let hash: string | null | undefined = body.addToken === null ? null : undefined;
      if (typeof body.addToken === "string") {
        // Turning it off is always allowed; turning it on needs the plan.
        if (!resolveCaps(me).twoWayTransfers) {
          set.status = 403;
          return {
            error: "Your plan does not include transfers that others can add to.",
            code: "two_way_not_in_plan",
            upgradeUrl: "/pricing",
          };
        }
        const bytes = /^[A-Za-z0-9_-]+$/.test(body.addToken)
          ? new Uint8Array(Buffer.from(body.addToken, "base64url"))
          : null;
        if (!bytes || bytes.length !== ADD_TOKEN_BYTES) {
          set.status = 400;
          return { error: "addToken must be 32 bytes (base64url)." };
        }
        hash = hashAddToken(bytes);
      }
      if (hash === undefined && body.notify === undefined) {
        set.status = 400;
        return { error: "Nothing to change." };
      }
      if (!(await setOwnedTransferAdding(me.id, params.id, { addTokenHash: hash, notifyOnAdd: body.notify }))) {
        set.status = 404;
        return { error: "Not found" };
      }
      set.status = 204;
      return null;
    },
    {
      body: t.Object({
        addToken: t.Optional(t.Union([t.String({ maxLength: 64 }), t.Null()])),
        notify: t.Optional(t.Boolean()),
      }),
    },
  )

  // Start adding files to a finished transfer of one's own. The files then
  // go through /api/upload as usual. Any account may; see ADR-0018.
  .post(
    "/transfers/:id/additions",
    async ({ me, params, originRejected, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const limit = await checkRateLimit(me.id, rateLimiters.meTransferAdd);
      if (!limit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(limit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }
      const transfer = NANOID_PATTERN.test(params.id) ? await getCompletedValidTransfer(params.id) : null;
      if (!transfer || transfer.userId !== me.id) {
        set.status = 404;
        return { error: "Not found" };
      }
      const caps = resolveCaps(me);
      const addition = await createAddition(transfer, true);
      set.status = 201;
      return {
        transferId: addition.id,
        expiresAt: addition.expiresAt.toISOString(),
        maxFileSize: caps.maxFileSize,
        maxTotalSize: caps.maxTransferSize,
      };
    },
    { params: t.Object({ id: t.String() }) },
  )

  // A download link for the owner. It spends none of the transfer's
  // downloads and needs no password: the session proves ownership.
  .get(
    "/transfers/:id/files/:fileId/url",
    async ({ me, params, set }) => {
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const limit = await checkRateLimit(me.id, rateLimiters.meTransferDownload);
      if (!limit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(limit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }
      const found =
        NANOID_PATTERN.test(params.id) && NANOID_PATTERN.test(params.fileId)
          ? await getOwnedLiveFile(me.id, params.id, params.fileId)
          : null;
      if (!found) {
        set.status = 404;
        return { error: "Not found" };
      }
      const presigned = await getPresignedDownloadUrl(found.file.r2Key, found.expiresAt);
      return {
        downloadUrl: presigned.url,
        expiresAt: presigned.expiresAt.toISOString(),
        size: Number(found.file.size),
      };
    },
    { params: t.Object({ id: t.String(), fileId: t.String() }) },
  )

  // One file out of a finished transfer. The last one takes the transfer with it.
  .delete(
    "/transfers/:id/files/:fileId",
    async ({ me, params, originRejected, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }
      const deleteLimit = await checkRateLimit(me.id, rateLimiters.meTransfersDelete);
      if (!deleteLimit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(deleteLimit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }
      if (!NANOID_PATTERN.test(params.id) || !NANOID_PATTERN.test(params.fileId)) {
        set.status = 404;
        return { error: "Not found" };
      }

      const result = await deleteOwnedTransferFile(me.id, params.id, params.fileId);
      if (!result.ok) {
        set.status = result.reason === "storage" ? 502 : 404;
        return {
          error: result.reason === "storage" ? "Could not remove the file. Try again." : "Not found",
        };
      }
      return { remaining: result.remaining };
    },
  )

  // Account export — GDPR Article 20 (data portability).
  .get(
    "/export",
    async ({ me, ipContext, request, set }) => {
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }

      const limit = await checkRateLimit(me.id, rateLimiters.accountExport);
      if (!limit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(limit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }

      const exportData = await buildAccountExport(me);

      await logAuthEvent({
        eventType: "account_exported",
        userId: me.id,
        email: me.email,
        ipContext,
        userAgent: request.headers.get("user-agent"),
      });

      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      set.headers["Content-Type"] = "application/json; charset=utf-8";
      set.headers["Content-Disposition"] = `attachment; filename="tessil-export-${me.id}-${stamp}.json"`;
      set.headers["Cache-Control"] = "no-store, max-age=0";
      set.headers["Pragma"] = "no-cache";

      return exportData;
    },
  )

  // Account erasure — GDPR Article 17 (right to erasure).
  .delete(
    "/",
    async ({ me, ipContext, originRejected, request, body, cookie, set }) => {
      if (originRejected) {
        set.status = 403;
        return { error: "Forbidden" };
      }
      if (!me) {
        set.status = 401;
        return { error: "Not authenticated" };
      }

      const limit = await checkRateLimit(me.id, rateLimiters.accountDelete);
      if (!limit.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(limit.resetIn);
        return { error: "Rate limit exceeded. Try again later." };
      }

      // Typed-email confirmation gate. Case-insensitive + trimmed
      // via normaliseEmail; mismatch is opaque.
      const confirmEmail = typeof body?.confirmEmail === "string" ? body.confirmEmail : "";
      if (!confirmEmail || normaliseEmail(confirmEmail) !== me.email) {
        set.status = 400;
        return { error: "Confirmation does not match account email." };
      }

      const userAgent = request.headers.get("user-agent");

      // Snapshot email before erasure — we need it for the notification send
      // after the user row is gone.
      const formerEmail = me.email;
      const formerLocale = mailLocale(me.locale);

      await eraseAccount({ user: me, ipContext, userAgent });

      // Best-effort notification. The erasure already committed, so
      // a send failure must not turn the response into a 5xx.
      try {
        await sendAccountDeletedNotification({ to: formerEmail, locale: formerLocale });
      } catch (err) {
        console.error("[erasure] account-deleted notification send failed:", err);
      }

      // Clear the session cookie so the client drops its stale state.
      cookie[SESSION_COOKIE_NAME]?.set({
        value: "",
        ...SESSION_COOKIE_OPTIONS,
        maxAge: 0,
      });

      set.status = 204;
      return null;
    },
    {
      body: t.Object({
        confirmEmail: t.String({ maxLength: 320 }),
      }),
    },
  );
