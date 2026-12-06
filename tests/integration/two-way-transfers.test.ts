// Transfers that people with the link can add files to, and deleting
// several transfers at once. See docs/adr/0018-two-things-transfers-and-forms.md.

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { eq } from "drizzle-orm";
import { createApp } from "../../src/app";
import { db } from "../../src/db";
import { transfers, users } from "../../src/db/schema";
import { claimAddNotice, getStoredBytes, transfersOwedAddNotice } from "../../src/services/file.service";
import { buildAddedNotice } from "../../src/services/email.service";
import { resetRateLimits } from "../../src/services/ratelimit.service";
import { authedRequest, createAuthedUser } from "../helpers/auth";
import { ensureMigrations, resetDb } from "../helpers/db";

const APP_URL = process.env.APP_URL!;
const JSON_HEADERS = { Origin: APP_URL, "Content-Type": "application/json" };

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

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const TOKEN = b64(new Uint8Array(32).fill(7));
const OTHER_TOKEN = b64(new Uint8Array(32).fill(8));
const FILE_FIELDS = {
  contentType: "application/octet-stream",
  encryptedName: "x".repeat(32),
  encryptedNameIv: "y".repeat(24),
  fileIv: "z".repeat(24),
};

function call(cookie: string | null, method: string, path: string, body?: object, headers: object = {}) {
  const init: RequestInit = { method, headers: { ...JSON_HEADERS, ...headers } };
  if (body) init.body = JSON.stringify(body);
  const url = `${APP_URL}${path}`;
  return app.handle(cookie ? authedRequest(cookie, url, init) : new Request(url, init));
}

async function account(tier = "pro") {
  const authed = await createAuthedUser();
  await db.update(users).set({ tier }).where(eq(users.id, authed.user.id));
  return authed;
}

/** A finished transfer with one file. */
async function send(cookie: string | null, extra: object = {}, size = 1024) {
  const created = await call(cookie, "POST", "/api/upload/create-transfer", { expiresInHours: 24, ...extra });
  if (created.status !== 200) return { created, transferId: "", fileId: "" };
  const { transferId } = (await created.json()) as { transferId: string };
  const init = await call(cookie, "POST", "/api/upload/init-multipart", { transferId, size, ...FILE_FIELDS });
  expect(init.status).toBe(200);
  const { fileId } = (await init.json()) as { fileId: string };
  const done = await call(cookie, "POST", "/api/upload/complete", { transferId });
  expect(done.status).toBe(200);
  return { created, transferId, fileId };
}

function startAddition(transferId: string, addToken = TOKEN, headers: object = {}) {
  return call(null, "POST", `/api/transfers/${transferId}/additions`, { addToken }, headers);
}

/** A whole addition by an outsider with the link. */
async function add(parentId: string, size = 2048) {
  const res = await startAddition(parentId);
  expect(res.status).toBe(201);
  const { transferId } = (await res.json()) as { transferId: string };
  const init = await call(null, "POST", "/api/upload/init-multipart", { transferId, size, ...FILE_FIELDS });
  expect(init.status).toBe(200);
  const { fileId } = (await init.json()) as { fileId: string };
  const done = await call(null, "POST", "/api/upload/complete", { transferId });
  expect(done.status).toBe(200);
  return { transferId, fileId };
}

type Listing = { canAdd: boolean; files: { id: string; added?: boolean; addedAt?: string }[] };
const listing = async (id: string) =>
  (await (await call(null, "GET", `/api/download/transfer/${id}`)).json()) as Listing;

describe("turning it on", () => {
  it("is refused without an account, and works on a free one", async () => {
    expect((await send(null, { addToken: TOKEN })).created.status).toBe(403);
    const free = await account("free");
    const { transferId } = await send(free.cookie, { addToken: TOKEN });
    expect((await listing(transferId)).canAdd).toBe(true);
  });

  it("holds what others add to a free transfer to its size", async () => {
    const free = await account("free");
    const { transferId } = await send(free.cookie, { addToken: TOKEN });
    await add(transferId, 700 * 1024 * 1024);
    const res = await startAddition(transferId);
    const { transferId: next } = (await res.json()) as { transferId: string };
    const init = await call(null, "POST", "/api/upload/init-multipart", {
      transferId: next,
      size: 400 * 1024 * 1024,
      ...FILE_FIELDS,
    });
    expect(init.status).toBe(413);
  });

  it("works when sending on a paid plan", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    expect((await listing(transferId)).canAdd).toBe(true);
  });

  it("can be switched on and off afterwards by the owner only", async () => {
    const pro = await account();
    const other = await account();
    const { transferId } = await send(pro.cookie);
    expect((await listing(transferId)).canAdd).toBe(false);

    const path = `/api/me/transfers/${transferId}/adding`;
    expect((await call(other.cookie, "PUT", path, { addToken: TOKEN })).status).toBe(404);
    expect((await call(pro.cookie, "PUT", path, { addToken: "short" })).status).toBe(400);
    expect((await call(pro.cookie, "PUT", path, { addToken: TOKEN })).status).toBe(204);
    expect((await listing(transferId)).canAdd).toBe(true);
    expect((await call(pro.cookie, "PUT", path, { addToken: null })).status).toBe(204);
    expect((await startAddition(transferId)).status).toBe(404);
  });

});

describe("adding files", () => {
  it("lists added files for everyone with the link, marked as added", async () => {
    const pro = await account();
    const { transferId, fileId } = await send(pro.cookie, { addToken: TOKEN });
    const added = await add(transferId);

    const body = await listing(transferId);
    expect(body.files.map((f) => f.id)).toEqual([fileId, added.fileId]);
    expect(body.files[0].added).toBeUndefined();
    expect(body.files[1].added).toBe(true);
    expect(typeof body.files[1].addedAt).toBe("string");

    const url = await call(null, "GET", `/api/download/file/${added.fileId}/url`);
    expect(url.status).toBe(200);
  });

  it("shows them to the owner with a count", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    const added = await add(transferId);

    const list = (await (await call(pro.cookie, "GET", "/api/me/transfers")).json()) as {
      transfers: { id: string; canAdd: boolean; addedCount: number; fileCount: number }[];
    };
    expect(list.transfers).toHaveLength(1);
    expect(list.transfers[0]).toMatchObject({ id: transferId, canAdd: true, addedCount: 1, fileCount: 1 });

    const files = (await (await call(pro.cookie, "GET", `/api/me/transfers/${transferId}/files`)).json()) as {
      files: { id: string; addedAt?: string }[];
    };
    expect(files.files).toHaveLength(2);
    expect(files.files.find((f) => f.id === added.fileId)?.addedAt).toBeDefined();
  });

  it("needs the right token, and looks like nothing without it", async () => {
    const pro = await account();
    const twoWay = await send(pro.cookie, { addToken: TOKEN });
    const oneWay = await send(pro.cookie);
    expect((await startAddition(twoWay.transferId, OTHER_TOKEN)).status).toBe(404);
    expect((await startAddition(oneWay.transferId)).status).toBe(404);
    expect((await startAddition("x".repeat(21))).status).toBe(404);
  });

  it("is refused after the transfer has expired", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    await db.update(transfers).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(transfers.id, transferId));
    expect((await startAddition(transferId)).status).toBe(404);
  });

  it("needs the password token on a protected transfer", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN, password: "a-long-verifier" });
    expect((await startAddition(transferId)).status).toBe(401);

    const verify = await call(null, "POST", `/api/download/transfer/${transferId}/verify`, {
      password: "a-long-verifier",
    });
    const { accessToken } = (await verify.json()) as { accessToken: string };
    const started = await startAddition(transferId, TOKEN, { "x-transfer-token": accessToken });
    expect(started.status).toBe(201);

    // The added file sits behind the same password.
    const addition = ((await started.json()) as { transferId: string }).transferId;
    const init = await call(null, "POST", "/api/upload/init-multipart", {
      transferId: addition,
      size: 10,
      ...FILE_FIELDS,
    });
    const { fileId } = (await init.json()) as { fileId: string };
    expect((await call(null, "POST", "/api/upload/complete", { transferId: addition })).status).toBe(200);
    expect((await call(null, "GET", `/api/download/file/${fileId}/url`)).status).toBe(401);
    const withToken = await call(null, "GET", `/api/download/file/${fileId}/url`, undefined, {
      "x-transfer-token": accessToken,
    });
    expect(withToken.status).toBe(200);
  });

  it("never serves an addition on its own", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    const added = await add(transferId);
    expect((await call(null, "GET", `/api/download/transfer/${added.transferId}`)).status).toBe(404);
  });

  it("counts added bytes against the owner", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN }, 1000);
    await add(transferId, 500);
    expect(await getStoredBytes(pro.user.id)).toBe(1500);
  });

  it("stays closed to more files once an addition is finished", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    const added = await add(transferId);
    const again = await call(null, "POST", "/api/upload/init-multipart", {
      transferId: added.transferId,
      size: 10,
      ...FILE_FIELDS,
    });
    expect(again.status).toBe(409);
  });
});

describe("removing", () => {
  it("lets the owner remove an added file and nobody else", async () => {
    const pro = await account();
    const other = await account();
    const { transferId, fileId } = await send(pro.cookie, { addToken: TOKEN });
    const added = await add(transferId);
    const path = `/api/me/transfers/${transferId}/files/${added.fileId}`;

    expect((await call(other.cookie, "DELETE", path)).status).toBe(404);
    const res = await call(pro.cookie, "DELETE", path);
    expect(res.status).toBe(200);
    expect(((await res.json()) as { remaining: number }).remaining).toBe(1);

    const body = await listing(transferId);
    expect(body.files.map((f) => f.id)).toEqual([fileId]);
  });

  it("takes the added files along when the transfer is deleted", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    const added = await add(transferId);
    expect((await call(pro.cookie, "DELETE", `/api/me/transfers/${transferId}`)).status).toBe(204);

    const [row] = await db.select().from(transfers).where(eq(transfers.id, added.transferId));
    expect(row.isDeleted).toBe(true);
    expect((await call(null, "GET", `/api/download/file/${added.fileId}/url`)).status).toBe(404);
    expect(await getStoredBytes(pro.user.id)).toBe(0);
  });
});

describe("email when files are added", () => {
  const adding = (id: string) => `/api/me/transfers/${id}/adding`;

  it("is off by default and switched by the owner", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    await add(transferId);
    expect(await claimAddNotice(transferId)).toBeNull();

    expect((await call(pro.cookie, "PUT", adding(transferId), {})).status).toBe(400);
    expect((await call(pro.cookie, "PUT", adding(transferId), { notify: true })).status).toBe(204);
    const list = (await (await call(pro.cookie, "GET", "/api/me/transfers")).json()) as {
      transfers: { notifyOnAdd: boolean; canAdd: boolean }[];
    };
    expect(list.transfers[0]).toMatchObject({ notifyOnAdd: true, canAdd: true });
  });

  it("announces the first at once, then waits and counts", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    await call(pro.cookie, "PUT", adding(transferId), { notify: true });

    const first = await claimAddNotice(transferId);
    expect(first).toMatchObject({ email: pro.user.email, count: 1 });
    // Inside the quiet interval nothing more is sent.
    expect(await claimAddNotice(transferId)).toBeNull();
    expect(await transfersOwedAddNotice()).toEqual([]);

    // Two more arrive; once the interval has passed the sweep owes one email for both.
    await db
      .update(transfers)
      .set({ addNotifiedAt: new Date(Date.now() - 11 * 60 * 1000) })
      .where(eq(transfers.id, transferId));
    await add(transferId);
    await add(transferId);
    // The arrivals above claim it themselves, without being awaited. Let
    // them land, then wind back again to read the count.
    await Bun.sleep(100);
    await db
      .update(transfers)
      .set({ addNotifiedAt: new Date(Date.now() - 11 * 60 * 1000) })
      .where(eq(transfers.id, transferId));
    await db
      .update(transfers)
      .set({ completedAt: new Date() })
      .where(eq(transfers.parentId, transferId));
    expect(await transfersOwedAddNotice()).toEqual([transferId]);
    expect((await claimAddNotice(transferId))?.count).toBe(2);
  });

  it("stops when adding is switched off", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    await call(pro.cookie, "PUT", adding(transferId), { notify: true });
    await call(pro.cookie, "PUT", adding(transferId), { addToken: null });
    expect(await claimAddNotice(transferId)).toBeNull();
  });

  it("links to the list, never to the transfer", () => {
    for (const locale of ["en", "nl"] as const) {
      const one = buildAddedNotice({ count: 1, locale });
      expect(one.button.url.endsWith("/dashboard")).toBe(true);
      expect(one.subject.length).toBeGreaterThan(10);
      expect(buildAddedNotice({ count: 3, locale }).heading).toContain("3");
    }
  });
});

describe("deleting several at once", () => {
  it("deletes the caller's own and skips the rest", async () => {
    const pro = await account();
    const other = await account();
    const a = await send(pro.cookie);
    const b = await send(pro.cookie);
    const theirs = await send(other.cookie);

    const res = await call(pro.cookie, "POST", "/api/me/transfers/delete", {
      ids: [a.transferId, b.transferId, theirs.transferId, "nonsense"],
    });
    expect(res.status).toBe(200);
    const { deleted } = (await res.json()) as { deleted: string[] };
    expect(deleted.sort()).toEqual([a.transferId, b.transferId].sort());
    expect((await call(null, "GET", `/api/download/transfer/${theirs.transferId}`)).status).toBe(200);
    expect((await call(null, "GET", `/api/download/transfer/${a.transferId}`)).status).toBe(404);
  });

  it("needs a session", async () => {
    expect((await call(null, "POST", "/api/me/transfers/delete", { ids: ["x".repeat(21)] })).status).toBe(401);
  });
});

describe("adding to your own transfer", () => {
  async function addOwn(cookie: string, parentId: string, size = 2048) {
    const res = await call(cookie, "POST", `/api/me/transfers/${parentId}/additions`);
    expect(res.status).toBe(201);
    const { transferId } = (await res.json()) as { transferId: string };
    const init = await call(cookie, "POST", "/api/upload/init-multipart", { transferId, size, ...FILE_FIELDS });
    const { fileId } = (await init.clone().json()) as { fileId: string };
    if (init.status === 200) expect((await call(cookie, "POST", "/api/upload/complete", { transferId })).status).toBe(200);
    return { init, transferId, fileId };
  }

  type Mine = { transfers: { id: string; fileCount: number; totalBytes: number; addedCount: number }[] };

  it("works on a free account, with adding by others off", async () => {
    const free = await account("free");
    const { transferId } = await send(free.cookie);
    const { fileId } = await addOwn(free.cookie, transferId);

    // An ordinary file of the transfer for whoever opens the link.
    const seen = await listing(transferId);
    expect(seen.canAdd).toBe(false);
    expect(seen.files.find((f) => f.id === fileId)).toEqual(expect.not.objectContaining({ added: true }));
    expect(seen.files).toHaveLength(2);

    const list = (await (await call(free.cookie, "GET", "/api/me/transfers")).json()) as Mine;
    expect(list.transfers[0]).toMatchObject({ fileCount: 2, totalBytes: 1024 + 2048, addedCount: 0 });

    const one = await call(free.cookie, "GET", `/api/me/transfers/${transferId}`);
    expect(((await one.json()) as { transfer: Mine["transfers"][0] }).transfer).toMatchObject({ id: transferId, fileCount: 2 });
    const stranger = await account("free");
    expect((await call(stranger.cookie, "GET", `/api/me/transfers/${transferId}`)).status).toBe(404);

    const url = await call(null, "GET", `/api/download/file/${fileId}/url`);
    expect(url.status).toBe(200);
  });

  it("is refused to anyone but the owner, and on a transfer that is gone", async () => {
    const owner = await account("free");
    const other = await account("pro");
    const { transferId } = await send(owner.cookie);
    const path = `/api/me/transfers/${transferId}/additions`;
    expect((await call(other.cookie, "POST", path)).status).toBe(404);
    expect((await call(null, "POST", path)).status).toBe(401);

    await db.update(transfers).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(transfers.id, transferId));
    expect((await call(owner.cookie, "POST", path)).status).toBe(404);
  });

  it("stops taking files once the transfer is deleted", async () => {
    const owner = await account("free");
    const { transferId } = await send(owner.cookie);
    const res = await call(owner.cookie, "POST", `/api/me/transfers/${transferId}/additions`);
    const addition = ((await res.json()) as { transferId: string }).transferId;
    expect((await call(owner.cookie, "DELETE", `/api/me/transfers/${transferId}`)).status).toBeLessThan(300);
    const init = await call(owner.cookie, "POST", "/api/upload/init-multipart", { transferId: addition, size: 10, ...FILE_FIELDS });
    // The addition went with its transfer.
    expect(init.status).toBe(404);
  });

  it("counts as the owner's own sending, within their file size", async () => {
    const free = await account("free");
    const { transferId } = await send(free.cookie);
    const tooBig = await addOwn(free.cookie, transferId, 2 * 1024 * 1024 * 1024);
    expect(tooBig.init.status).toBe(400);

    await addOwn(free.cookie, transferId, 4096);
    const usage = (await (await call(free.cookie, "GET", "/api/me/usage")).json()) as {
      monthlyVolume: { usedBytes: number };
    };
    expect(usage.monthlyVolume.usedBytes).toBe(1024 + 4096);
  });

  it("keeps the whole transfer within the plan's size", async () => {
    const free = await account("free");
    const { transferId } = await send(free.cookie, {}, 600 * 1024 * 1024);
    expect((await addOwn(free.cookie, transferId, 300 * 1024 * 1024)).init.status).toBe(200);
    const over = await addOwn(free.cookie, transferId, 300 * 1024 * 1024);
    expect(over.init.status).toBe(400);
    expect(((await over.init.json()) as { code: string }).code).toBe("transfer_too_large");
  });

  it("sends no email about files the owner added", async () => {
    const pro = await account();
    const { transferId } = await send(pro.cookie, { addToken: TOKEN });
    await call(pro.cookie, "PUT", `/api/me/transfers/${transferId}/adding`, { notify: true });
    await addOwn(pro.cookie, transferId);
    expect(await claimAddNotice(transferId)).toMatchObject({ count: 1 });
    await db.update(transfers).set({ addNotifiedAt: new Date(Date.now() - 3600_000) }).where(eq(transfers.id, transferId));
    expect(await transfersOwedAddNotice()).toEqual([]);
  });

  it("gives the owner download links that spend none of the transfer's downloads", async () => {
    const owner = await account("free");
    const other = await account("free");
    const { transferId, fileId } = await send(owner.cookie, { maxDownloads: 1 });
    const added = await addOwn(owner.cookie, transferId);
    const url = (id: string, file: string) => `/api/me/transfers/${id}/files/${file}/url`;

    for (const file of [fileId, added.fileId, fileId]) {
      const res = await call(owner.cookie, "GET", url(transferId, file));
      expect(res.status).toBe(200);
      expect(typeof ((await res.json()) as { downloadUrl: string }).downloadUrl).toBe("string");
    }
    expect((await call(other.cookie, "GET", url(transferId, fileId))).status).toBe(404);
    expect((await call(null, "GET", url(transferId, fileId))).status).toBe(401);
    // The one download the transfer allows is still there for the recipient.
    expect((await call(null, "GET", `/api/download/file/${fileId}/url`)).status).toBe(200);

    const mine = await send(other.cookie);
    expect((await call(owner.cookie, "GET", url(transferId, mine.fileId))).status).toBe(404);
    await db.update(transfers).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(transfers.id, transferId));
    expect((await call(owner.cookie, "GET", url(transferId, fileId))).status).toBe(404);
  });

  it("lets the owner remove what they added", async () => {
    const free = await account("free");
    const { transferId } = await send(free.cookie);
    const { fileId } = await addOwn(free.cookie, transferId);
    expect((await call(free.cookie, "DELETE", `/api/me/transfers/${transferId}/files/${fileId}`)).status).toBeLessThan(300);
    expect((await listing(transferId)).files).toHaveLength(1);
  });
});
