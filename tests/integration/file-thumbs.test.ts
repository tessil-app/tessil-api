// Previews: a small encrypted picture stored beside a file (ADR-0019).
// Covers the upload routes, the public links, and that a preview never
// counts as a download or outlives its file's upload.

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { eq } from "drizzle-orm";
import { createApp } from "../../src/app";
import { db } from "../../src/db";
import { files, transfers } from "../../src/db/schema";
import { completeTransfer, createFile, createTransfer, THUMB_MAX_BYTES } from "../../src/services/file.service";
import { ensureMigrations, resetDb } from "../helpers/db";

const APP_URL = process.env.APP_URL!;
const ORIGIN_HEADER = { Origin: APP_URL, "Content-Type": "application/json" };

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

function post(path: string, body: object) {
  return app.handle(new Request(`${APP_URL}${path}`, { method: "POST", headers: ORIGIN_HEADER, body: JSON.stringify(body) }));
}
function get(path: string) {
  return app.handle(new Request(`${APP_URL}${path}`));
}
async function openTransfer() {
  const transfer = await createTransfer(1);
  const file = await createFile({
    transferId: transfer.id,
    encryptedName: "x".repeat(32),
    encryptedNameIv: "y".repeat(24),
    fileIv: "z".repeat(24),
    size: 1024,
    mimeType: "image/jpeg",
  });
  return { transfer, file };
}
const PART = [{ partNumber: 1, etag: "etag" }];
const rowOf = async (id: string) => (await db.select().from(files).where(eq(files.id, id)))[0]!;

describe("POST /api/upload/thumb/init", () => {
  it("returns one part link of exactly the declared size", async () => {
    const { transfer, file } = await openTransfer();
    const res = await post("/api/upload/thumb/init", { transferId: transfer.id, fileId: file.id, size: 4096 });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { uploadId: string; partUrls: { contentLength: number }[] };
    expect(body.partUrls).toHaveLength(1);
    expect(body.partUrls[0]!.contentLength).toBe(4096);
    const row = await rowOf(file.id);
    expect(row.thumbSize).toBe(4096);
    expect(row.thumbUploadId).toBe(body.uploadId);
  });

  it("refuses a preview larger than the cap", async () => {
    const { transfer, file } = await openTransfer();
    const res = await post("/api/upload/thumb/init", { transferId: transfer.id, fileId: file.id, size: THUMB_MAX_BYTES + 1 });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect((await rowOf(file.id)).thumbSize).toBeNull();
  });

  it("gives a file one preview only", async () => {
    const { transfer, file } = await openTransfer();
    const body = { transferId: transfer.id, fileId: file.id, size: 4096 };
    expect((await post("/api/upload/thumb/init", body)).status).toBe(200);
    expect((await post("/api/upload/thumb/init", body)).status).toBe(409);
  });

  it("refuses a file of another transfer and a finished transfer", async () => {
    const a = await openTransfer();
    const b = await openTransfer();
    const crossed = await post("/api/upload/thumb/init", { transferId: a.transfer.id, fileId: b.file.id, size: 4096 });
    expect(crossed.status).toBe(404);
    await completeTransfer(a.transfer.id);
    const late = await post("/api/upload/thumb/init", { transferId: a.transfer.id, fileId: a.file.id, size: 4096 });
    expect(late.status).toBe(404);
  });
});

describe("previews of a live transfer", () => {
  async function withThumb() {
    const { transfer, file } = await openTransfer();
    await post("/api/upload/thumb/init", { transferId: transfer.id, fileId: file.id, size: 4096 });
    const done = await post("/api/upload/thumb/complete", { transferId: transfer.id, fileId: file.id, parts: PART });
    expect(done.status).toBe(200);
    return { transfer, file };
  }

  it("are listed, marked on the file, and cost no download", async () => {
    const { transfer, file } = await withThumb();
    await completeTransfer(transfer.id);

    const meta = (await (await get(`/api/download/transfer/${transfer.id}`)).json()) as { files: { id: string; thumb?: boolean }[] };
    expect(meta.files[0]!.thumb).toBe(true);

    const res = await get(`/api/download/transfer/${transfer.id}/thumbs`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { thumbs: { fileId: string; url: string }[] };
    expect(body.thumbs).toHaveLength(1);
    expect(body.thumbs[0]!.fileId).toBe(file.id);
    expect(body.thumbs[0]!.url).toContain(".thumb");

    expect((await rowOf(file.id)).downloadCount).toBe(0);
    const [t] = await db.select().from(transfers).where(eq(transfers.id, transfer.id));
    expect(t!.downloadCount).toBe(0);
  });

  it("are not served before the transfer is finished", async () => {
    const { transfer } = await withThumb();
    expect((await get(`/api/download/transfer/${transfer.id}/thumbs`)).status).toBe(404);
  });

  it("stay behind the transfer's password", async () => {
    const { transfer } = await withThumb();
    await completeTransfer(transfer.id);
    await db.update(transfers).set({ passwordHash: "set" }).where(eq(transfers.id, transfer.id));
    expect((await get(`/api/download/transfer/${transfer.id}/thumbs`)).status).toBe(401);
  });

  it("a file without a preview is not marked and not listed", async () => {
    const { transfer } = await openTransfer();
    await completeTransfer(transfer.id);
    const meta = (await (await get(`/api/download/transfer/${transfer.id}`)).json()) as { files: { thumb?: boolean }[] };
    expect(meta.files[0]!.thumb).toBeUndefined();
    const body = (await (await get(`/api/download/transfer/${transfer.id}/thumbs`)).json()) as { thumbs: unknown[] };
    expect(body.thumbs).toHaveLength(0);
  });
});

describe("finishing a transfer", () => {
  it("closes a preview upload that never finished", async () => {
    const { transfer, file } = await openTransfer();
    await post("/api/upload/thumb/init", { transferId: transfer.id, fileId: file.id, size: 4096 });
    const res = await post("/api/upload/complete", { transferId: transfer.id });
    expect(res.status).toBe(200);
    const row = await rowOf(file.id);
    expect(row.thumbUploadId).toBeNull();
    expect(row.thumbSize).toBeNull();
  });
});
