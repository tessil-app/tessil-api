// Faults found in the review of December 2026. See docs/audit/41-review-2026-12.md.

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { eq } from "drizzle-orm";
import { nanoid } from "nanoid";
import { createApp } from "../../src/app";
import { eraseAccount } from "../../src/auth/users";
import { db } from "../../src/db";
import { authEvents, transfers, users, webauthnChallenges } from "../../src/db/schema";
import { cleanupAuthArtefacts, cleanupSoftDeletedTransfers } from "../../src/services/cleanup.service";
import { abortTransfer } from "../../src/services/file.service";
import { resetRateLimits } from "../../src/services/ratelimit.service";
import { errorSummary } from "../../src/utils/errorSummary";
import { resolveIpContext } from "../../src/utils/ipContext";
import { authedRequest, createAuthedUser, testIpContext } from "../helpers/auth";
import { ensureMigrations, resetDb } from "../helpers/db";

const APP_URL = process.env.APP_URL!;
const MB = 1024 * 1024;
const TOKEN = Buffer.from(new Uint8Array(32).fill(7)).toString("base64url");
const FILE_FIELDS = {
  contentType: "application/octet-stream",
  encryptedName: "x".repeat(32),
  encryptedNameIv: "y".repeat(24),
  fileIv: "z".repeat(24),
};

let app: ReturnType<typeof createApp>;
beforeAll(async () => {
  await ensureMigrations();
  app = createApp();
});
beforeEach(async () => {
  await resetDb();
  await resetRateLimits();
});
afterAll(resetDb);

function call(cookie: string | null, method: string, path: string, body?: object) {
  const init: RequestInit = {
    method,
    headers: { Origin: APP_URL, "Content-Type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  };
  const url = `${APP_URL}${path}`;
  return app.handle(cookie ? authedRequest(cookie, url, init) : new Request(url, init));
}

async function upload(cookie: string | null, transferId: string, size = 1024) {
  const init = await call(cookie, "POST", "/api/upload/init-multipart", { transferId, size, ...FILE_FIELDS });
  expect(init.status).toBe(200);
  const { fileId } = (await init.json()) as { fileId: string };
  expect((await call(cookie, "POST", "/api/upload/complete", { transferId })).status).toBe(200);
  return fileId;
}

/** A finished transfer of an account with one file of its own and one added by someone else. */
async function twoWay(extra: object = {}) {
  const owner = await createAuthedUser();
  const created = await call(owner.cookie, "POST", "/api/upload/create-transfer", {
    expiresInHours: 24,
    addToken: TOKEN,
    ...extra,
  });
  const { transferId } = (await created.json()) as { transferId: string };
  const own = await upload(owner.cookie, transferId);
  const started = await call(null, "POST", `/api/transfers/${transferId}/additions`, { addToken: TOKEN });
  const { transferId: additionId } = (await started.json()) as { transferId: string };
  const added = await upload(null, additionId);
  return { owner, transferId, additionId, own, added };
}

const get = async (fileId: string) => (await call(null, "GET", `/api/download/file/${fileId}/url`)).status;

describe("a transfer with added files", () => {
  it("lives on when its original file is removed, and goes with its last file", async () => {
    const t = await twoWay();
    const del = (id: string) => call(t.owner.cookie, "DELETE", `/api/me/transfers/${t.transferId}/files/${id}`);
    expect(await (await del(t.own)).json()).toEqual({ remaining: 1 });
    expect(await get(t.added)).toBe(200);
    expect(await (await del(t.added)).json()).toEqual({ remaining: 0 });
    const [row] = await db.select().from(transfers).where(eq(transfers.id, t.transferId));
    expect(row?.isDeleted ?? true).toBe(true);
  });

  it("holds each file, added or not, to the download limit", async () => {
    const t = await twoWay({ maxDownloads: 1 });
    expect(await get(t.own)).toBe(200);
    expect(await get(t.own)).toBe(404);
    expect(await get(t.added)).toBe(200);
    expect(await get(t.added)).toBe(404);
    const mine = await call(t.owner.cookie, "GET", `/api/me/transfers/${t.transferId}/files/${t.own}/url`);
    expect(mine.status).toBe(200);
  });

  it("leaves nothing behind when the account is deleted", async () => {
    const t = await twoWay();
    await eraseAccount({ user: t.owner.user, ipContext: testIpContext(), userAgent: null });
    expect(await db.select().from(transfers)).toHaveLength(0);
  });

  it("sweeps added files whose transfer is already gone", async () => {
    const t = await twoWay();
    await db.update(transfers).set({ parentId: nanoid() }).where(eq(transfers.id, t.additionId));
    await cleanupSoftDeletedTransfers();
    expect(await db.select().from(transfers).where(eq(transfers.id, t.additionId))).toHaveLength(0);
  });
});

describe("cancelling an upload", () => {
  it("gives the monthly volume back once", async () => {
    const start = async () => {
      const res = await call(null, "POST", "/api/upload/create-transfer", { expiresInHours: 24 });
      const { transferId } = (await res.json()) as { transferId: string };
      const init = await call(null, "POST", "/api/upload/init-multipart", { transferId, size: 400 * MB, ...FILE_FIELDS });
      return { transferId, status: init.status };
    };
    const first = await start();
    const aborts = [1, 2].map(() => call(null, "POST", "/api/upload/abort", { transferId: first.transferId }));
    await Promise.all(aborts);
    expect((await start()).status).toBe(200);
    expect((await start()).status).toBe(429);
  });

  it("never removes a transfer that has finished", async () => {
    const t = await twoWay();
    expect(await abortTransfer(t.transferId)).toBeNull();
    expect(await get(t.own)).toBe(200);
  });
});

describe("what stays behind", () => {
  it("clears the email on sign-in requests when an account is deleted", async () => {
    const { user } = await createAuthedUser();
    await db.insert(authEvents).values({ eventType: "magic_link_requested", email: user.email });
    await eraseAccount({ user, ipContext: testIpContext(), userAgent: null });
    expect(await db.select().from(authEvents).where(eq(authEvents.email, user.email))).toHaveLength(0);
    expect(await db.select().from(users).where(eq(users.id, user.id))).toHaveLength(0);
  });

  it("purges old passkey challenges and keeps open ones", async () => {
    const row = (expiresAt: Date) => ({
      id: nanoid(),
      challenge: Buffer.alloc(32),
      kind: "authentication",
      expiresAt,
    });
    const open = row(new Date(Date.now() + 60_000));
    await db.insert(webauthnChallenges).values([row(new Date(Date.now() - 2 * 3600_000)), open]);
    await cleanupAuthArtefacts();
    expect((await db.select().from(webauthnChallenges)).map((r) => r.id)).toEqual([open.id]);
  });

  it("keeps query parameters out of the logs", async () => {
    const email = "someone@tessil.test";
    await db.insert(users).values({ id: nanoid(), email });
    const err = await db.insert(users).values({ id: nanoid(), email }).then(() => null, (e: unknown) => e);
    expect(err).not.toBeNull();
    expect(errorSummary(err)).toContain("23505");
    expect(errorSummary(err)).not.toContain(email);
  });
});

describe("limits per connection", () => {
  const id = (ip: string) =>
    resolveIpContext(new Headers({ "cf-connecting-ip": ip })).networkHmac("salt").toString("hex");

  it("counts an IPv6 /64 as one, and other networks apart", () => {
    expect(id("2001:db8:1:2::1")).toBe(id("2001:db8:1:2:ffff:1:2:3"));
    expect(id("2001:DB8:1:2::1")).toBe(id("2001:0db8:0001:0002::9"));
    expect(id("2001:db8::1")).toBe(id("2001:db8:0:0:5::"));
    expect(id("2001:db8:1:2::1")).not.toBe(id("2001:db8:1:3::1"));
    expect(id("192.0.2.1")).not.toBe(id("192.0.2.2"));
  });
});
