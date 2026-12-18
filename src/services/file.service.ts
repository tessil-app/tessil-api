import { createHash, timingSafeEqual } from 'node:crypto';
import { eq, and, or, gt, lt, desc, sql, notExists, inArray, count, isNull } from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';
import { nanoid } from 'nanoid';
import { db } from '../db';
import { transfers, files, portals, users, transferEvents, type NewTransfer, type NewFile, type Transfer, type File } from '../db/schema';

// Optional encrypted-title pair carried alongside transfer creation.
// Both fields are set together or not at all (server invariant — see
// docs/adr/0005-encrypted-transfer-title-scope.md). Caller validates
// the base64 / length shape; this layer only persists.
export interface TransferTitleInput {
  encryptedTitle: string;
  encryptedTitleIv: string;
}

// Transfer operations
export async function createTransfer(
  expiresInHours: number,
  password?: string,
  maxDownloads?: number,
  userId?: string | null,
  title?: TransferTitleInput | null,
  passwordSalt?: string | null,
  deviceId?: string | null,
  addTokenHash?: string | null,
): Promise<Transfer> {
  const id = nanoid();
  const expiresAt = new Date();
  expiresAt.setTime(expiresAt.getTime() + expiresInHours * 60 * 60 * 1000);

  // Hash password if provided (Argon2id via Bun)
  const passwordHash = password ? await Bun.password.hash(password) : null;

  const [transfer] = await db.insert(transfers).values({
    id,
    expiresAt,
    passwordHash,
    passwordSalt: passwordHash ? (passwordSalt ?? null) : null,
    maxDownloads: maxDownloads ?? null,
    isCompleted: false,
    userId: userId ?? null,
    encryptedTitle: title?.encryptedTitle ?? null,
    encryptedTitleIv: title?.encryptedTitleIv ?? null,
    deviceId: deviceId ?? null,
    addTokenHash: addTokenHash ?? null,
  }).returning();

  return transfer;
}

export const ADD_TOKEN_BYTES = 32;

/** What to store for a transfer's add token. */
export function hashAddToken(token: Uint8Array): string {
  return createHash('sha256').update(token).digest('hex');
}

/** True when the transfer accepts added files and `token` is the one for it. */
export function addTokenMatches(transfer: Pick<Transfer, 'addTokenHash'>, token: Uint8Array): boolean {
  if (transfer.addTokenHash === null) return false;
  const expected = Buffer.from(transfer.addTokenHash, 'hex');
  const actual = Buffer.from(hashAddToken(token), 'hex');
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

// Changes whether a finished transfer of the user's takes added files (a
// hash, or null to stop) and whether they are emailed about them. False
// when it is not theirs, gone or unfinished.
export async function setOwnedTransferAdding(
  userId: string,
  transferId: string,
  change: { addTokenHash?: string | null; notifyOnAdd?: boolean },
): Promise<boolean> {
  const updated = await db
    .update(transfers)
    .set({
      ...(change.addTokenHash !== undefined ? { addTokenHash: change.addTokenHash } : {}),
      ...(change.notifyOnAdd !== undefined ? { notifyOnAdd: change.notifyOnAdd } : {}),
      // Nothing to announce once adding is off.
      ...(change.addTokenHash === null ? { notifyOnAdd: false } : {}),
    })
    .where(
      and(
        eq(transfers.id, transferId),
        eq(transfers.userId, userId),
        eq(transfers.isDeleted, false),
        eq(transfers.isCompleted, true),
      ),
    )
    .returning({ id: transfers.id });
  return updated.length > 0;
}

// An addition: files someone with the link adds to a finished transfer.
// Like a deposit it is a transfer of its own with no owner, so uploading
// works as it always does. It ends when its parent does.
export async function createAddition(
  parent: Pick<Transfer, 'id' | 'expiresAt'>,
  byOwner = false,
): Promise<Transfer> {
  const [transfer] = await db.insert(transfers).values({
    id: nanoid(),
    parentId: parent.id,
    addedByOwner: byOwner,
    expiresAt: parent.expiresAt,
    isCompleted: false,
  }).returning();
  return transfer;
}

const ADD_NOTICE_INTERVAL = sql`interval '10 minutes'`;

/**
 * Claims the right to email a transfer's owner about added files: at once
 * for the first, then at most once per interval. Returns who to tell and
 * how many additions arrived since the last email, or null when no email
 * is due. The claim locks the row, so parallel additions cannot both win.
 */
export async function claimAddNotice(
  parentId: string,
): Promise<{ email: string; locale: string | null; count: number } | null> {
  const claimed = await db.execute<{ prev: Date | string | null; user_id: string }>(sql`
    WITH prev AS (
      SELECT id, user_id, add_notified_at FROM transfers
      WHERE id = ${parentId}
        AND notify_on_add AND is_deleted = false AND user_id IS NOT NULL
        AND (add_notified_at IS NULL OR add_notified_at < now() - ${ADD_NOTICE_INTERVAL})
      FOR UPDATE
    )
    UPDATE transfers t SET add_notified_at = now()
    FROM prev WHERE t.id = prev.id
    RETURNING prev.add_notified_at AS prev, prev.user_id AS user_id
  `);
  const row = [...claimed][0];
  if (!row) return null;

  let arrived = 1;
  if (row.prev !== null) {
    const [n] = await db
      .select({ n: count() })
      .from(transfers)
      .where(
        and(
          eq(transfers.parentId, parentId),
          eq(transfers.isCompleted, true),
          eq(transfers.addedByOwner, false),
          sql`${transfers.completedAt} > ${new Date(row.prev).toISOString()}::timestamptz`,
        ),
      );
    arrived = Number(n?.n ?? 0);
  }
  const [owner] = await db
    .select({ email: users.email, locale: users.locale, deletedAt: users.deletedAt })
    .from(users)
    .where(eq(users.id, row.user_id))
    .limit(1);
  if (!owner || owner.deletedAt) return null;
  return { email: owner.email, locale: owner.locale, count: arrived };
}

/** Transfers with additions nobody was emailed about, whose quiet interval has passed. */
export async function transfersOwedAddNotice(): Promise<string[]> {
  const rows = await db.execute<{ id: string }>(sql`
    SELECT p.id FROM transfers p
    WHERE p.notify_on_add AND p.is_deleted = false
      AND p.add_notified_at < now() - ${ADD_NOTICE_INTERVAL}
      AND EXISTS (
        SELECT 1 FROM transfers a
        WHERE a.parent_id = p.id AND a.is_completed AND NOT a.added_by_owner
          AND a.completed_at > p.add_notified_at
      )
  `);
  return [...rows].map((r) => r.id);
}

export interface AddedFile extends File {
  addedAt: Date;
  /** The transfer's owner added it. It is then an ordinary file of the transfer. */
  byOwner: boolean;
}

/** Files of the finished additions to a transfer, oldest first. */
export async function getAddedFiles(parentId: string): Promise<AddedFile[]> {
  const rows = await db
    .select({
      file: files,
      completedAt: transfers.completedAt,
      createdAt: transfers.createdAt,
      byOwner: transfers.addedByOwner,
    })
    .from(files)
    .innerJoin(transfers, eq(transfers.id, files.transferId))
    .where(
      and(
        eq(transfers.parentId, parentId),
        eq(transfers.isCompleted, true),
        eq(transfers.isDeleted, false),
        eq(files.isDeleted, false),
      ),
    )
    .orderBy(transfers.createdAt, files.createdAt);
  return rows.map((r) => ({ ...r.file, addedAt: r.completedAt ?? r.createdAt, byOwner: r.byOwner }));
}

// Owner-scoped title update. Returns true on success, false when
// the transfer doesn't exist, isn't owned by `userId`, or is
// soft-deleted — the route layer collapses all three to a 404 to
// avoid an existence oracle.
//
// Pass `null` for both fields to clear the title. The
// both-or-neither invariant is enforced at the route layer before
// this is called.
export async function setOwnedTransferTitle(
  userId: string,
  transferId: string,
  encryptedTitle: string | null,
  encryptedTitleIv: string | null,
): Promise<boolean> {
  const updated = await db
    .update(transfers)
    .set({ encryptedTitle, encryptedTitleIv })
    .where(
      and(
        eq(transfers.id, transferId),
        eq(transfers.userId, userId),
        eq(transfers.isDeleted, false),
      ),
    )
    .returning({ id: transfers.id });

  return updated.length > 0;
}

// A deposit: a transfer uploaded through a portal. It has no owner, no
// password and no download limit, and is kept for the portal owner's
// retention period.
export async function createDeposit(
  portalId: string,
  retentionDays: number,
  title?: TransferTitleInput | null,
): Promise<Transfer> {
  const [transfer] = await db.insert(transfers).values({
    id: nanoid(),
    portalId,
    expiresAt: new Date(Date.now() + retentionDays * 24 * 60 * 60 * 1000),
    isCompleted: false,
    encryptedTitle: title?.encryptedTitle ?? null,
    encryptedTitleIv: title?.encryptedTitleIv ?? null,
  }).returning();
  return transfer;
}

// Marks the transfer live. Optional `vaultWrap` writes the per-transfer
// vault column in the same UPDATE — caller has already validated the
// blob layout (60 bytes). Anonymous and unvaulted callers leave it NULL.
// See docs/adr/0004-vault-redesign-password-and-recovery-phrase.md.
// Returns false when the transfer was already completed or its file
// set no longer matches `expectedFileCount` (the set the caller verified).
export async function completeTransfer(
  id: string,
  vaultWrap?: { wrappedKey?: Uint8Array; sealedKey?: Uint8Array },
  expectedFileCount?: number,
): Promise<boolean> {
  const updated = await db
    .update(transfers)
    .set({
      isCompleted: true,
      completedAt: sql`now()`,
      ...(vaultWrap?.wrappedKey ? { wrappedKey: vaultWrap.wrappedKey } : {}),
      ...(vaultWrap?.sealedKey ? { sealedKey: vaultWrap.sealedKey } : {}),
    })
    .where(
      and(
        eq(transfers.id, id),
        eq(transfers.isCompleted, false),
        expectedFileCount === undefined
          ? undefined
          : sql`(select count(*) from ${files} where ${files.transferId} = ${transfers.id} and ${files.isDeleted} = false) = ${expectedFileCount}`,
      ),
    )
    .returning({ id: transfers.id });
  return updated.length > 0;
}

export async function verifyTransferPassword(transferId: string, password: string): Promise<boolean> {
  const transfer = await getTransferById(transferId);
  if (!transfer || !transfer.passwordHash) return false;

  return Bun.password.verify(password, transfer.passwordHash);
}

export async function getTransferById(id: string): Promise<Transfer | null> {
  const [transfer] = await db
    .select()
    .from(transfers)
    .where(
      and(
        eq(transfers.id, id),
        eq(transfers.isDeleted, false)
      )
    )
    .limit(1);

  return transfer ?? null;
}

export async function getValidTransfer(id: string): Promise<Transfer | null> {
  const transfer = await getTransferById(id);

  if (!transfer) return null;

  // Check if expired
  if (new Date(transfer.expiresAt) < new Date()) {
    return null;
  }

  // Check download limit
  if (transfer.maxDownloads !== null && transfer.downloadCount >= transfer.maxDownloads) {
    return null;
  }

  return transfer;
}

// The public download path. A deposit is never served here: it has no
// share link, and only the portal's members may read it.
export async function getCompletedValidTransfer(id: string): Promise<Transfer | null> {
  const transfer = await getValidTransfer(id);
  if (!transfer || transfer.portalId !== null || transfer.parentId !== null) return null;

  // Only expose completed transfers to downloaders
  if (!transfer.isCompleted) return null;

  return transfer;
}

// Atomic "may I download this file?" gate. `max_downloads` caps each
// file separately, so one recipient can fetch every file of a transfer
// on a single download. The transfer's download_count is the number of
// complete downloads: the lowest count across its files.
//
// The transfer row is locked first, so concurrent claims cannot both
// pass a stale read and overshoot the cap.
//
// Returns the transfer's download_count on success, or null when the
// file is no longer downloadable. Callers cannot distinguish why
// (expired / deleted / not completed / cap reached); the route layer
// collapses all of them into a single 404 per doc 20 §4.
export async function claimDownloadSlot(fileId: string): Promise<number | null> {
  return db.transaction(async (tx) => {
    const [row] = await tx
      .select({ id: transfers.id, maxDownloads: transfers.maxDownloads })
      .from(files)
      .innerJoin(transfers, eq(transfers.id, files.transferId))
      .where(
        and(
          eq(files.id, fileId),
          eq(files.isDeleted, false),
          eq(transfers.isDeleted, false),
          eq(transfers.isCompleted, true),
          gt(transfers.expiresAt, new Date()),
        ),
      )
      .for('update', { of: transfers });
    if (!row) return null;

    const claimed = await tx
      .update(files)
      .set({ downloadCount: sql`${files.downloadCount} + 1` })
      .where(
        and(
          eq(files.id, fileId),
          row.maxDownloads === null ? undefined : lt(files.downloadCount, row.maxDownloads),
        ),
      )
      .returning({ id: files.id });
    if (claimed.length === 0) return null;

    const [lowest] = await tx
      .select({ count: sql<number>`min(${files.downloadCount})` })
      .from(files)
      .where(and(eq(files.transferId, row.id), eq(files.isDeleted, false)));
    const downloadCount = Number(lowest?.count ?? 0);

    await tx.update(transfers).set({ downloadCount }).where(eq(transfers.id, row.id));
    return downloadCount;
  });
}

async function logTransferEvent(
  event: 'completed' | 'expired' | 'aborted',
  transfer: Transfer,
  fileCount: number,
  totalBytes: number
): Promise<void> {
  try {
    await db.insert(transferEvents).values({
      event,
      transferId: transfer.id,
      fileCount,
      totalBytes,
      downloadCount: transfer.downloadCount,
      hasPassword: transfer.passwordHash !== null,
      maxDownloads: transfer.maxDownloads ?? null,
    });
  } catch (err) {
    // Logging must never break the main flow
    console.error('[log] Failed to write transfer event:', err);
  }
}

async function hardDeleteTransfer(id: string): Promise<void> {
  await db.delete(files).where(eq(files.transferId, id));
  await db.delete(transfers).where(eq(transfers.id, id));
}

// Removes the stored bytes behind file rows: the open multipart upload,
// if any, and the object. Returns false when storage refused, in which
// case the caller must keep the rows: they are the only record of the
// keys, and deleting them would orphan the ciphertext for good.
export async function removeStoredFiles(
  rows: (Pick<File, 'r2Key' | 'uploadId'> & Partial<Pick<File, 'thumbSize' | 'thumbUploadId'>>)[],
): Promise<boolean> {
  const { abortMultipartUpload, deleteFromR2 } = await import('./r2.service');
  let allRemoved = true;
  for (const row of rows) {
    try {
      if (row.uploadId) await abortMultipartUpload(row.r2Key, row.uploadId);
      await deleteFromR2(row.r2Key);
      // The preview goes with its file.
      if (row.thumbUploadId && row.thumbUploadId !== THUMB_CLAIMED) {
        await abortMultipartUpload(thumbKeyOf(row), row.thumbUploadId);
      }
      if (row.thumbSize != null) await deleteFromR2(thumbKeyOf(row));
    } catch (err) {
      allRemoved = false;
      console.error(`[storage] Failed to remove ${row.r2Key}:`, err);
    }
  }
  return allRemoved;
}

// Storage first, rows second. Returns false, leaving the rows for the
// next sweep, when storage could not be cleared.
async function removeTransfer(
  transfer: Transfer,
  event: 'expired' | 'aborted',
): Promise<boolean> {
  const transferFiles = await getFilesForTransfer(transfer.id);
  if (!(await removeStoredFiles(transferFiles))) return false;

  const totalBytes = transferFiles.reduce((sum, f) => sum + f.size, 0);
  await logTransferEvent(event, transfer, transferFiles.length, totalBytes);
  await hardDeleteTransfer(transfer.id);
  return true;
}

export async function abortTransfer(id: string): Promise<boolean> {
  const transfer = await getTransferById(id);
  if (!transfer) return true;
  return removeTransfer(transfer, 'aborted');
}

export async function deleteExpiredTransfer(transfer: Transfer): Promise<boolean> {
  return removeTransfer(transfer, 'expired');
}

export async function logCompletedTransfer(transfer: Transfer): Promise<void> {
  const transferFiles = await getFilesForTransfer(transfer.id);
  const totalBytes = transferFiles.reduce((sum, f) => sum + f.size, 0);
  await logTransferEvent('completed', transfer, transferFiles.length, totalBytes);
}

export async function markTransferAsDeleted(id: string): Promise<void> {
  await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(eq(transfers.id, id));
}

// Owner-scoped list with per-row file aggregates. Cursor is the
// createdAt of the last row from the previous page (ISO string).
// `wrappedKey` is base64url-encoded when present and NULL when the
// row is unvaulted.
export interface OwnedTransferSummary {
  id: string;
  createdAt: Date;
  expiresAt: Date;
  fileCount: number;
  totalBytes: number;
  downloadCount: number;
  isCompleted: boolean;
  hasPassword: boolean;
  wrappedKey: string | null;
  encryptedTitle: string | null;
  encryptedTitleIv: string | null;
  /** The access key that sent it, if one did. Its wrapped key is that key's, not the vault's. */
  deviceId: string | null;
  /** People with the link may add files. */
  canAdd: boolean;
  /** Files others have added so far. */
  addedCount: number;
  /** The owner is emailed when files are added. */
  notifyOnAdd: boolean;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export async function listTransfersForUser(
  userId: string,
  cursor: Date | null,
  limit: number,
  /** Only what this access key sent. */
  deviceId?: string,
  /** Only this one. */
  onlyId?: string,
): Promise<OwnedTransferSummary[]> {
  const whereClauses = [
    eq(transfers.userId, userId),
    eq(transfers.isDeleted, false),
    // Deposits sent to the account's portals are not its transfers.
    ...(deviceId ? [eq(transfers.deviceId, deviceId)] : []),
    ...(onlyId ? [eq(transfers.id, onlyId)] : []),
  ];
  if (cursor) {
    whereClauses.push(lt(transfers.createdAt, cursor));
  }

  const rows = await db
    .select({
      id: transfers.id,
      createdAt: transfers.createdAt,
      expiresAt: transfers.expiresAt,
      downloadCount: transfers.downloadCount,
      isCompleted: transfers.isCompleted,
      passwordHash: transfers.passwordHash,
      wrappedKey: transfers.wrappedKey,
      encryptedTitle: transfers.encryptedTitle,
      encryptedTitleIv: transfers.encryptedTitleIv,
      deviceId: transfers.deviceId,
      addTokenHash: transfers.addTokenHash,
      notifyOnAdd: transfers.notifyOnAdd,
      addedCount: sql<number>`(
        select count(*) from files af
        join transfers ad on ad.id = af.transfer_id
        where ad.parent_id = "transfers"."id" and ad.is_completed = true and ad.added_by_owner = false
          and ad.is_deleted = false and af.is_deleted = false
      )`,
      // What the owner added later counts as the transfer's own.
      ownAddedCount: sql<number>`(
        select count(*) from files af
        join transfers ad on ad.id = af.transfer_id
        where ad.parent_id = "transfers"."id" and ad.is_completed = true and ad.added_by_owner = true
          and ad.is_deleted = false and af.is_deleted = false
      )`,
      ownAddedBytes: sql<number>`(
        select coalesce(sum(af.size), 0) from files af
        join transfers ad on ad.id = af.transfer_id
        where ad.parent_id = "transfers"."id" and ad.is_completed = true and ad.added_by_owner = true
          and ad.is_deleted = false and af.is_deleted = false
      )`,
      fileCount: sql<number>`coalesce(count(${files.id}) filter (where ${files.isDeleted} = false), 0)`,
      totalBytes: sql<number>`coalesce(sum(${files.size}) filter (where ${files.isDeleted} = false), 0)`,
    })
    .from(transfers)
    .leftJoin(files, eq(files.transferId, transfers.id))
    .where(and(...whereClauses))
    .groupBy(transfers.id)
    .orderBy(desc(transfers.createdAt))
    .limit(limit);

  return rows.map((r) => ({
    id: r.id,
    createdAt: r.createdAt,
    expiresAt: r.expiresAt,
    downloadCount: r.downloadCount,
    isCompleted: r.isCompleted,
    hasPassword: r.passwordHash !== null,
    wrappedKey: r.wrappedKey ? bytesToBase64Url(r.wrappedKey) : null,
    encryptedTitle: r.encryptedTitle,
    encryptedTitleIv: r.encryptedTitleIv,
    deviceId: r.deviceId,
    canAdd: r.addTokenHash !== null,
    notifyOnAdd: r.notifyOnAdd,
    addedCount: Number(r.addedCount ?? 0),
    // postgres.js returns bigint aggregates as strings — coerce explicitly
    fileCount: Number(r.fileCount ?? 0) + Number(r.ownAddedCount ?? 0),
    totalBytes: Number(r.totalBytes ?? 0) + Number(r.ownAddedBytes ?? 0),
  }));
}

// Per-file metadata for an owned transfer. Used by the dashboard
// to decrypt filenames after unwrapping K_transfer. Returns null
// when the transfer does not exist or is not owned by `userId`;
// the route layer collapses both to a 404.
export interface OwnedTransferFileMetadata {
  id: string;
  encryptedName: string;
  encryptedNameIv: string;
  size: number;
  mimeType: string | null;
  fileIv: string;
  /** Set on a file someone with the link added: when it arrived. */
  addedAt?: string;
}

/**
 * A file of a live transfer the account owns, or of an addition to it.
 * For the owner's own download, which spends none of the transfer's.
 */
export async function getOwnedLiveFile(
  userId: string,
  transferId: string,
  fileId: string,
): Promise<{ file: File; expiresAt: Date } | null> {
  const transfer = await getCompletedValidTransfer(transferId);
  if (!transfer || transfer.userId !== userId) return null;
  const [row] = await db
    .select({ file: files })
    .from(files)
    .innerJoin(transfers, eq(transfers.id, files.transferId))
    .where(
      and(
        eq(files.id, fileId),
        eq(files.isDeleted, false),
        eq(transfers.isDeleted, false),
        eq(transfers.isCompleted, true),
        or(eq(transfers.id, transferId), eq(transfers.parentId, transferId)),
      ),
    )
    .limit(1);
  return row ? { file: row.file, expiresAt: transfer.expiresAt } : null;
}

export async function getFileMetadataForOwnedTransfer(
  userId: string,
  transferId: string
): Promise<OwnedTransferFileMetadata[] | null> {
  const [transfer] = await db
    .select({ id: transfers.id, userId: transfers.userId, isDeleted: transfers.isDeleted })
    .from(transfers)
    .where(eq(transfers.id, transferId))
    .limit(1);

  if (!transfer || transfer.isDeleted || transfer.userId !== userId) {
    return null;
  }

  const rows = await db
    .select({
      id: files.id,
      encryptedName: files.encryptedName,
      encryptedNameIv: files.encryptedNameIv,
      size: files.size,
      mimeType: files.mimeType,
      fileIv: files.fileIv,
    })
    .from(files)
    .where(and(eq(files.transferId, transferId), eq(files.isDeleted, false)));

  const added = await getAddedFiles(transferId);
  return [
    ...rows.map((r) => ({
      id: r.id,
      encryptedName: r.encryptedName,
      encryptedNameIv: r.encryptedNameIv,
      size: Number(r.size),
      mimeType: r.mimeType,
      fileIv: r.fileIv,
    })),
    ...added.map((f) => ({
      id: f.id,
      encryptedName: f.encryptedName,
      encryptedNameIv: f.encryptedNameIv,
      size: Number(f.size),
      mimeType: f.mimeType,
      fileIv: f.fileIv,
      ...(f.byOwner ? {} : { addedAt: f.addedAt.toISOString() }),
    })),
  ];
}

// What others added goes when the transfer does.
async function softDeleteAdditions(parentIds: string[]): Promise<void> {
  if (parentIds.length === 0) return;
  await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(and(inArray(transfers.parentId, parentIds), eq(transfers.isDeleted, false)));
}

/** Deletes those of `ids` the user owns. Returns the ones that went. */
export async function softDeleteOwnedTransfers(userId: string, ids: string[]): Promise<string[]> {
  if (ids.length === 0) return [];
  const updated = await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(and(inArray(transfers.id, ids), eq(transfers.userId, userId), eq(transfers.isDeleted, false)))
    .returning({ id: transfers.id });
  const gone = updated.map((r) => r.id);
  await softDeleteAdditions(gone);
  return gone;
}

// Returns true when a row was soft-deleted, false when not found
// or not owned (caller maps both to 404 to avoid an existence oracle).
export async function softDeleteOwnedTransfer(userId: string, transferId: string): Promise<boolean> {
  const updated = await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(
      and(
        eq(transfers.id, transferId),
        eq(transfers.userId, userId),
        eq(transfers.isDeleted, false),
      )
    )
    .returning({ id: transfers.id });

  if (updated.length > 0) await softDeleteAdditions([transferId]);
  return updated.length > 0;
}

/**
 * Removes one file from a finished transfer of the user's: its stored
 * bytes first, then its row. Taking the last file marks the transfer
 * deleted. "not_found" covers not theirs, already gone and unfinished, so
 * IDs cannot be probed; "storage" means nothing was changed.
 */
export async function deleteOwnedTransferFile(
  userId: string,
  transferId: string,
  fileId: string,
): Promise<{ ok: true; remaining: number } | { ok: false; reason: 'not_found' | 'storage' }> {
  const [transfer] = await db
    .select({ id: transfers.id })
    .from(transfers)
    .where(
      and(
        eq(transfers.id, transferId),
        eq(transfers.userId, userId),
        eq(transfers.isDeleted, false),
        eq(transfers.isCompleted, true),
      ),
    )
    .limit(1);
  if (!transfer) return { ok: false, reason: 'not_found' };
  const [file] = await db
    .select()
    .from(files)
    .where(and(eq(files.id, fileId), eq(files.isDeleted, false)))
    .limit(1);
  if (!file) return { ok: false, reason: 'not_found' };

  // A file someone added sits in an addition to this transfer. Removing
  // it never takes the owner's transfer with it.
  if (file.transferId !== transferId) {
    const [addition] = await db
      .select({ id: transfers.id })
      .from(transfers)
      .where(
        and(
          eq(transfers.id, file.transferId),
          eq(transfers.parentId, transferId),
          eq(transfers.isDeleted, false),
          eq(transfers.isCompleted, true),
        ),
      )
      .limit(1);
    if (!addition) return { ok: false, reason: 'not_found' };
    if (!(await removeStoredFiles([file]))) return { ok: false, reason: 'storage' };
    await deleteFileById(file.id);
    const [inAddition] = await db
      .select({ n: count() })
      .from(files)
      .where(and(eq(files.transferId, addition.id), eq(files.isDeleted, false)));
    if (Number(inAddition?.n ?? 0) === 0) await markTransferAsDeleted(addition.id);
    const [own] = await db
      .select({ n: count() })
      .from(files)
      .where(and(eq(files.transferId, transferId), eq(files.isDeleted, false)));
    return { ok: true, remaining: Number(own?.n ?? 0) };
  }

  if (!(await removeStoredFiles([file]))) return { ok: false, reason: 'storage' };
  await deleteFileById(file.id);

  const [left] = await db
    .select({ n: count() })
    .from(files)
    .where(and(eq(files.transferId, transferId), eq(files.isDeleted, false)));
  const remaining = Number(left?.n ?? 0);
  if (remaining === 0) await softDeleteOwnedTransfer(userId, transferId);
  return { ok: true, remaining };
}

/** Deletes a transfer only if this access key sent it. */
export async function softDeleteDeviceTransfer(deviceId: string, transferId: string): Promise<boolean> {
  const updated = await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(and(eq(transfers.id, transferId), eq(transfers.deviceId, deviceId), eq(transfers.isDeleted, false)))
    .returning({ id: transfers.id });
  if (updated.length > 0) await softDeleteAdditions([transferId]);
  return updated.length > 0;
}

// Owner-soft-deleted rows awaiting storage cleanup + hard-delete by the
// background job. Distinct from expired/abandoned pickups.
export async function getSoftDeletedTransfers(): Promise<Transfer[]> {
  return db
    .select()
    .from(transfers)
    .where(eq(transfers.isDeleted, true));
}

// Storage cleanup + hard-delete for an owner-soft-deleted transfer. Logged
// to transfer_events as 'aborted' (user-initiated termination). User-attributed
// audit is logged separately to auth_events at the DELETE handler. See doc 20 §7.
export async function purgeOwnerDeletedTransfer(transfer: Transfer): Promise<boolean> {
  return removeTransfer(transfer, 'aborted');
}

// File operations
export async function createFile(data: Omit<NewFile, 'id' | 'r2Key' | 'storageType'>): Promise<File> {
  const id = nanoid();
  const storageKey = `uploads/${data.transferId}/${id}`;

  const [file] = await db.insert(files).values({
    id,
    r2Key: storageKey,
    ...data
  }).returning();

  return file;
}

// Bytes an account has stored right now: every file of every transfer it
// owns, and of every deposit in a portal it owns, that has not been
// deleted. Uploads in progress are included. Computed from the rows, so
// there is no separate counter to drift.
type Queryable = Pick<typeof db, 'select'>;

export async function getStoredBytes(userId: string, executor: Queryable = db): Promise<number> {
  const parent = alias(transfers, 'parent');
  const [row] = await executor
    .select({ total: sql<number>`coalesce(sum(${files.size}), 0)` })
    .from(files)
    .innerJoin(transfers, eq(transfers.id, files.transferId))
    .leftJoin(portals, eq(portals.id, transfers.portalId))
    .leftJoin(parent, eq(parent.id, transfers.parentId))
    .where(
      and(
        or(eq(transfers.userId, userId), eq(portals.ownerId, userId), eq(parent.userId, userId)),
        eq(transfers.isDeleted, false),
        eq(files.isDeleted, false),
      ),
    );
  return Number(row?.total ?? 0);
}

// Creates the file row only if it fits in the account's storage quota.
// The per-account lock makes check and insert one step, so parallel
// uploads cannot each see room for themselves. Returns null when full.
//
// `pending` applies to deposits: unfinished deposits in one portal may
// hold at most `maxBytes` between them. Space is reserved when an upload
// starts, so without this an outsider with the link could reserve the
// owner's whole quota without sending a byte.
export async function createFileWithinQuota(
  userId: string,
  /** Null on a plan without a storage quota; the pending limit still holds. */
  quotaBytes: number | null,
  data: Omit<NewFile, 'id' | 'r2Key' | 'storageType'>,
  pending?: { portalId: string; maxBytes: number } | { parentId: string; maxBytes: number },
): Promise<File | null> {
  return db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`storage:${userId}`}, 0))`);
    if (quotaBytes !== null) {
      const used = await getStoredBytes(userId, tx);
      if (used + data.size > quotaBytes) return null;
    }

    if (pending && 'parentId' in pending) {
      // Everything others have added to one transfer, finished or not.
      const [row] = await tx
        .select({ total: sql<number>`coalesce(sum(${files.size}), 0)` })
        .from(files)
        .innerJoin(transfers, eq(transfers.id, files.transferId))
        .where(
          and(
            eq(transfers.parentId, pending.parentId),
            eq(transfers.isDeleted, false),
            eq(files.isDeleted, false),
          ),
        );
      if (Number(row?.total ?? 0) + data.size > pending.maxBytes) return null;
    } else if (pending) {
      const [row] = await tx
        .select({ total: sql<number>`coalesce(sum(${files.size}), 0)` })
        .from(files)
        .innerJoin(transfers, eq(transfers.id, files.transferId))
        .where(
          and(
            eq(transfers.portalId, pending.portalId),
            eq(transfers.isCompleted, false),
            eq(transfers.isDeleted, false),
            eq(files.isDeleted, false),
          ),
        );
      if (Number(row?.total ?? 0) + data.size > pending.maxBytes) return null;
    }

    const id = nanoid();
    const [file] = await tx
      .insert(files)
      .values({ id, r2Key: `uploads/${data.transferId}/${id}`, ...data })
      .returning();
    return file;
  });
}

export async function getFilesByTransferId(transferId: string): Promise<File[]> {
  return db
    .select()
    .from(files)
    .where(
      and(
        eq(files.transferId, transferId),
        eq(files.isDeleted, false)
      )
    );
}

/** A transfer's own files plus all its owner added later, finished or not. */
export async function getOwnTotalSize(parentId: string): Promise<number> {
  const [row] = await db
    .select({ total: sql<number>`coalesce(sum(${files.size}), 0)` })
    .from(files)
    .innerJoin(transfers, eq(transfers.id, files.transferId))
    .where(
      and(
        or(
          eq(transfers.id, parentId),
          and(eq(transfers.parentId, parentId), eq(transfers.addedByOwner, true)),
        ),
        eq(transfers.isDeleted, false),
        eq(files.isDeleted, false),
      ),
    );
  return Number(row?.total ?? 0);
}

export async function getTransferTotalSize(transferId: string): Promise<number> {
  const [row] = await db
    .select({
      total: sql<number>`coalesce(sum(${files.size}), 0)`
    })
    .from(files)
    .where(
      and(
        eq(files.transferId, transferId),
        eq(files.isDeleted, false)
      )
    );

  // postgres.js returns bigint aggregate results as strings — coerce explicitly
  return Number(row?.total ?? 0);
}

export async function getFileById(id: string): Promise<File | null> {
  const [file] = await db
    .select()
    .from(files)
    .where(
      and(
        eq(files.id, id),
        eq(files.isDeleted, false)
      )
    )
    .limit(1);

  return file ?? null;
}

// ─── previews ────────────────────────────────────────────────────────────────

/** The most a preview may weigh, encrypted. */
export const THUMB_MAX_BYTES = 64 * 1024;
/** Held in thumb_upload_id between claiming a file's one preview and storage answering. */
export const THUMB_CLAIMED = 'claimed';

export function thumbKeyOf(file: Pick<File, 'r2Key'>): string {
  return `${file.r2Key}.thumb`;
}

/** Stored and finished, so it can be served. */
export function hasThumb(file: Pick<File, 'thumbSize' | 'thumbUploadId'>): boolean {
  return file.thumbSize !== null && file.thumbUploadId === null;
}

// A file gets one try at a preview. Returns false when it was already taken,
// so repeated calls cannot open upload after upload at the storage provider.
export async function claimThumb(fileId: string, size: number): Promise<boolean> {
  const claimed = await db
    .update(files)
    .set({ thumbSize: size, thumbUploadId: THUMB_CLAIMED })
    .where(and(eq(files.id, fileId), eq(files.isDeleted, false), isNull(files.thumbSize)))
    .returning({ id: files.id });
  return claimed.length > 0;
}

export async function setThumbUploadId(fileId: string, uploadId: string | null): Promise<void> {
  await db.update(files).set({ thumbUploadId: uploadId }).where(eq(files.id, fileId));
}

/** Forgets a preview that never finished. The file keeps its one try used. */
export async function dropThumb(fileId: string): Promise<void> {
  await db.update(files).set({ thumbSize: null, thumbUploadId: null }).where(eq(files.id, fileId));
}

// Called when a transfer goes live: an upload link for a preview must not
// outlive the upload it belongs to.
export async function closeOpenThumbs(rows: File[]): Promise<void> {
  const { abortMultipartUpload } = await import('./r2.service');
  for (const row of rows) {
    if (row.thumbUploadId === null) continue;
    try {
      if (row.thumbUploadId !== THUMB_CLAIMED) await abortMultipartUpload(thumbKeyOf(row), row.thumbUploadId);
      await dropThumb(row.id);
    } catch (err) {
      // Left for removeStoredFiles, which aborts it with the file.
      console.error(`[storage] Failed to close preview upload of ${row.id}:`, err);
    }
  }
}

export async function setFileUploadId(id: string, uploadId: string | null): Promise<void> {
  await db.update(files).set({ uploadId }).where(eq(files.id, id));
}

// Hard-delete a single file row by ID. Used by the multipart abort
// path — the file never completed so there's no risk of dangling
// transfer state, and the row should be gone (not soft-deleted) so
// it doesn't appear in any per-transfer queries.
// Returns whether this call removed the row, so a caller refunding
// something for the file does so exactly once however many requests race.
export async function deleteFileById(id: string): Promise<boolean> {
  const deleted = await db.delete(files).where(eq(files.id, id)).returning({ id: files.id });
  return deleted.length > 0;
}

export async function markFileAsDeleted(id: string): Promise<void> {
  await db
    .update(files)
    .set({ isDeleted: true })
    .where(eq(files.id, id));
}

// Cleanup operations
export async function getExpiredTransfers(): Promise<Transfer[]> {
  return db
    .select()
    .from(transfers)
    .where(
      and(
        eq(transfers.isDeleted, false),
        lt(transfers.expiresAt, new Date())
      )
    );
}

// Incomplete transfers nobody is uploading to any more. A transfer is
// left alone while any of its files could still be receiving parts,
// which is for as long as that file's upload URLs are valid.
const ABANDONED_GRACE_MS = 30 * 60 * 1000;

export async function getAbandonedTransfers(): Promise<Transfer[]> {
  const { UPLOAD_URL_EXPIRY } = await import('./r2.service');
  const idleCutoff = new Date(Date.now() - ABANDONED_GRACE_MS);
  const uploadCutoff = new Date(Date.now() - UPLOAD_URL_EXPIRY * 1000 - ABANDONED_GRACE_MS);
  return db
    .select()
    .from(transfers)
    .where(
      and(
        eq(transfers.isDeleted, false),
        eq(transfers.isCompleted, false),
        lt(transfers.createdAt, idleCutoff),
        notExists(
          db
            .select({ id: files.id })
            .from(files)
            .where(and(eq(files.transferId, transfers.id), gt(files.createdAt, uploadCutoff))),
        ),
      )
    );
}

export async function getFilesForTransfer(transferId: string): Promise<File[]> {
  return db
    .select()
    .from(files)
    .where(eq(files.transferId, transferId));
}

// ─── deposits, as a portal member sees them ─────────────────────────────────

/** The content type of a form response's answers file. See docs/adr/0016-encrypted-forms.md. */
export const ANSWERS_MIME_TYPE = 'application/vnd.tessil.answers+json';
// The visitor picks the content type, so a larger file is not treated as answers.
export const ANSWERS_MAX_BYTES = 2 * 1024 * 1024;

export interface DepositSummary {
  id: string;
  createdAt: Date;
  expiresAt: Date;
  sealedKey: Uint8Array;
  encryptedTitle: string | null;
  encryptedTitleIv: string | null;
  files: {
    id: string;
    encryptedName: string;
    encryptedNameIv: string;
    fileIv: string;
    size: number;
    mimeType: string | null;
  }[];
  /** Storage key of a form response's answers file, if it has one. */
  answersR2Key: string | null;
}

/** A short-lived link to a response's answers file, so a reader needs no request per response. */
export async function answersUrlOf(deposit: DepositSummary): Promise<string | null> {
  if (!deposit.answersR2Key) return null;
  const { getPresignedDownloadUrl } = await import('./r2.service');
  return (await getPresignedDownloadUrl(deposit.answersR2Key, deposit.expiresAt)).url;
}

/** Completed, unexpired deposits of a portal, newest first. */
export async function listDeposits(
  portalId: string,
  cursor: Date | null,
  limit: number,
): Promise<DepositSummary[]> {
  const rows = await db
    .select()
    .from(transfers)
    .where(
      and(
        eq(transfers.portalId, portalId),
        eq(transfers.isDeleted, false),
        eq(transfers.isCompleted, true),
        gt(transfers.expiresAt, new Date()),
        cursor ? lt(transfers.createdAt, cursor) : undefined,
      ),
    )
    .orderBy(desc(transfers.createdAt))
    .limit(limit);

  const result: DepositSummary[] = [];
  for (const row of rows) {
    if (!row.sealedKey) continue;
    const depositFiles = await getFilesByTransferId(row.id);
    result.push({
      id: row.id,
      createdAt: row.createdAt,
      expiresAt: row.expiresAt,
      sealedKey: row.sealedKey,
      encryptedTitle: row.encryptedTitle,
      encryptedTitleIv: row.encryptedTitleIv,
      files: depositFiles.map((f) => ({
        id: f.id,
        encryptedName: f.encryptedName,
        encryptedNameIv: f.encryptedNameIv,
        fileIv: f.fileIv,
        size: Number(f.size),
        mimeType: f.mimeType,
      })),
      answersR2Key:
        depositFiles.find((f) => f.mimeType === ANSWERS_MIME_TYPE && Number(f.size) <= ANSWERS_MAX_BYTES)
          ?.r2Key ?? null,
    });
  }
  return result;
}

/** A file of a live deposit in this portal, with the deposit's expiry; null otherwise. */
export async function getDepositFile(
  portalId: string,
  fileId: string,
): Promise<{ r2Key: string; size: number; expiresAt: Date } | null> {
  const [row] = await db
    .select({ r2Key: files.r2Key, size: files.size, expiresAt: transfers.expiresAt })
    .from(files)
    .innerJoin(transfers, eq(transfers.id, files.transferId))
    .where(
      and(
        eq(files.id, fileId),
        eq(files.isDeleted, false),
        eq(transfers.portalId, portalId),
        eq(transfers.isDeleted, false),
        eq(transfers.isCompleted, true),
        gt(transfers.expiresAt, new Date()),
      ),
    )
    .limit(1);
  return row ? { r2Key: row.r2Key, size: Number(row.size), expiresAt: row.expiresAt } : null;
}

/** Marks a deposit deleted; the sweep removes its storage. False when not in this portal. */
export async function softDeleteDeposit(portalId: string, transferId: string): Promise<boolean> {
  const updated = await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(
      and(
        eq(transfers.id, transferId),
        eq(transfers.portalId, portalId),
        eq(transfers.isDeleted, false),
      ),
    )
    .returning({ id: transfers.id });
  return updated.length > 0;
}

/**
 * Marks deleted every deposit whose portal no longer exists. Deleting a
 * portal marks its deposits itself; this catches one that was started in
 * the same instant, so nothing depends on winning that race.
 */
export async function markOrphanedDepositsDeleted(): Promise<number> {
  const updated = await db
    .update(transfers)
    .set({ isDeleted: true })
    .where(
      and(
        sql`${transfers.portalId} IS NOT NULL`,
        eq(transfers.isDeleted, false),
        notExists(db.select({ id: portals.id }).from(portals).where(eq(portals.id, transfers.portalId))),
      ),
    )
    .returning({ id: transfers.id });
  return updated.length;
}

/** Marks every deposit of a portal deleted, before the portal row goes. */
export async function softDeleteDepositsOf(
  portalIds: string[],
  executor: Pick<typeof db, 'update'> = db,
): Promise<void> {
  if (portalIds.length === 0) return;
  await executor
    .update(transfers)
    .set({ isDeleted: true })
    .where(inArray(transfers.portalId, portalIds));
}
