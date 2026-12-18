import { Elysia, t } from 'elysia';
import { getAddedFiles, getCompletedValidTransfer, getTransferById, getFilesByTransferId, getFileById, claimDownloadSlot, hasThumb, thumbKeyOf, verifyTransferPassword, type AddedFile } from '../services/file.service';
import type { File } from '../db/schema';
import { getPresignedDownloadUrl } from '../services/r2.service';
import { checkIpRateLimit, rateLimiters } from '../services/ratelimit.service';
import { ipContextPlugin } from '../auth/ipContextPlugin';
import { issueDownloadToken, verifyDownloadToken } from '../auth/downloadTokens';

// nanoid validation pattern (21 chars, URL-safe alphabet)
const NANOID_PATTERN = /^[A-Za-z0-9_-]{21}$/;
function isValidNanoId(id: string): boolean {
  return NANOID_PATTERN.test(id);
}

const fileOut = (file: File) => ({
  id: file.id,
  encryptedName: file.encryptedName,
  encryptedNameIv: file.encryptedNameIv,
  fileIv: file.fileIv,
  size: file.size,
  mimeType: file.mimeType,
  // Present only when the sender's browser stored a preview.
  ...(hasThumb(file) ? { thumb: true } : {}),
});
// A file someone with the link added says so, and when.
// What the owner added later is an ordinary file of the transfer.
const addedOut = (file: AddedFile) =>
  file.byOwner ? fileOut(file) : { ...fileOut(file), added: true, addedAt: file.addedAt.toISOString() };

export const downloadRoutes = new Elysia({ prefix: '/api/download' })
  .use(ipContextPlugin)
  // Get transfer metadata with all files
  .get('/transfer/:id', async ({ params, ipContext, set }) => {
    // Validate ID format first (prevents path traversal)
    if (!isValidNanoId(params.id)) {
      set.status = 404;
      return { error: 'Transfer not found or has expired' };
    }

    const rateLimit = await checkIpRateLimit(ipContext, rateLimiters.download);
    if (!rateLimit.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(rateLimit.resetIn);
      return { error: 'Rate limit exceeded. Try again later.' };
    }

    const transfer = await getCompletedValidTransfer(params.id);

    if (!transfer) {
      set.status = 404;
      return { error: 'Transfer not found or has expired' };
    }

    // Get all files for this transfer
    const files = await getFilesByTransferId(transfer.id);
    const added = await getAddedFiles(transfer.id);
    const canAdd = transfer.addTokenHash !== null;

    // If password protected, return limited metadata. The encrypted
    // title is safe to return pre-verify: the ciphertext is keyed
    // under the (still-wrapped) fragment key, so the recipient
    // can't decrypt it until they've entered the password and the
    // fragment key has been unwrapped.
    if (transfer.passwordHash) {
      return {
        id: transfer.id,
        expiresAt: transfer.expiresAt,
        passwordRequired: true,
        // NULL on older transfers: the client then sends the password itself.
        passwordSalt: transfer.passwordSalt,
        fileCount: files.length + added.length,
        canAdd,
        encryptedTitle: transfer.encryptedTitle,
        encryptedTitleIv: transfer.encryptedTitleIv,
      };
    }

    return {
      id: transfer.id,
      expiresAt: transfer.expiresAt,
      passwordRequired: false,
      canAdd,
      encryptedTitle: transfer.encryptedTitle,
      encryptedTitleIv: transfer.encryptedTitleIv,
      files: [...files.map(fileOut), ...added.map(addedOut)],
    };
  }, {
    params: t.Object({
      id: t.String()
    })
  })

  // Verify password and get full metadata
  .post('/transfer/:id/verify', async ({ params, body, ipContext, set }) => {
    // Validate ID format first
    if (!isValidNanoId(params.id)) {
      set.status = 404;
      return { error: 'Transfer not found or has expired' };
    }

    const rateLimit = await checkIpRateLimit(ipContext, rateLimiters.password);
    if (!rateLimit.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(rateLimit.resetIn);
      return { error: 'Too many password attempts. Try again later.' };
    }

    const transfer = await getCompletedValidTransfer(params.id);

    if (!transfer) {
      set.status = 404;
      return { error: 'Transfer not found or has expired' };
    }

    if (!transfer.passwordHash) {
      set.status = 400;
      return { error: 'Transfer is not password protected' };
    }

    const isValid = await verifyTransferPassword(params.id, body.password);

    if (!isValid) {
      set.status = 401;
      return { error: 'Incorrect password' };
    }

    // Get all files for this transfer
    const files = await getFilesByTransferId(transfer.id);
    const added = await getAddedFiles(transfer.id);

    // Issue a short-lived "password OK" token so subsequent
    // /file/:id/url calls under this transfer don't need to
    // re-verify the password. The token binds transferId + expiry
    // under DOWNLOAD_TOKEN_SECRET.
    const accessToken = await issueDownloadToken(transfer.id);

    return {
      id: transfer.id,
      expiresAt: transfer.expiresAt,
      passwordRequired: false,
      accessToken: accessToken.token,
      accessTokenExpiresAt: accessToken.expiresAt.toISOString(),
      canAdd: transfer.addTokenHash !== null,
      encryptedTitle: transfer.encryptedTitle,
      encryptedTitleIv: transfer.encryptedTitleIv,
      files: [...files.map(fileOut), ...added.map(addedOut)],
    };
  }, {
    params: t.Object({
      id: t.String({ minLength: 21, maxLength: 21 })
    }),
    body: t.Object({
      password: t.String({ maxLength: 256 })
    })
  })

  // Links to the previews of a transfer's files. A preview is a small
  // encrypted picture, so fetching one is not a download and counts as none.
  .get('/transfer/:id/thumbs', async ({ params, ipContext, request, set }) => {
    if (!isValidNanoId(params.id)) {
      set.status = 404;
      return { error: 'Transfer not found or has expired' };
    }
    const rateLimit = await checkIpRateLimit(ipContext, rateLimiters.download);
    if (!rateLimit.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(rateLimit.resetIn);
      return { error: 'Rate limit exceeded. Try again later.' };
    }
    const transfer = await getCompletedValidTransfer(params.id);
    // A deposit has no public download path, and neither has an addition on its own.
    if (!transfer || transfer.portalId !== null || transfer.parentId !== null) {
      set.status = 404;
      return { error: 'Transfer not found or has expired' };
    }
    if (transfer.passwordHash !== null) {
      const headerToken = request.headers.get('x-transfer-token');
      if (!headerToken || !(await verifyDownloadToken(headerToken, transfer.id))) {
        set.status = 401;
        return { error: 'Password verification required' };
      }
    }
    const all = [...(await getFilesByTransferId(transfer.id)), ...(await getAddedFiles(transfer.id))];
    const thumbs = [];
    for (const file of all) {
      if (!hasThumb(file)) continue;
      const presigned = await getPresignedDownloadUrl(thumbKeyOf(file), transfer.expiresAt);
      thumbs.push({ fileId: file.id, url: presigned.url, expiresAt: presigned.expiresAt.toISOString() });
    }
    return { thumbs };
  }, {
    params: t.Object({
      id: t.String()
    })
  })

  // Get presigned download URL for a file
  .get('/file/:id/url', async ({ params, ipContext, request, set }) => {
    // Validate ID format first
    if (!isValidNanoId(params.id)) {
      set.status = 404;
      return { error: 'File not found' };
    }

    // Per-minute rate limit
    const rateLimit = await checkIpRateLimit(ipContext, rateLimiters.download);
    if (!rateLimit.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(rateLimit.resetIn);
      return { error: 'Rate limit exceeded. Try again later.' };
    }

    // Daily download limit
    const dailyLimit = await checkIpRateLimit(ipContext, rateLimiters.dailyDownloads);
    if (!dailyLimit.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(dailyLimit.resetIn);
      return { error: `Daily download limit reached. You can download ${rateLimiters.dailyDownloads.maxRequests} files per day.` };
    }

    const file = await getFileById(params.id);

    if (!file) {
      set.status = 404;
      return { error: 'File not found' };
    }

    // Password gate. Only enforced for *live* transfers, so an
    // expired/deleted/not-yet-completed transfer always 404s
    // instead of leaking "this transfer was once
    // password-protected" via a 401. The token binds transferId
    // under DOWNLOAD_TOKEN_SECRET, so it cannot be replayed across
    // transfers.
    const ownRow = await getTransferById(file.transferId);
    // A deposit has no public download path, whoever knows its IDs.
    if (!ownRow || ownRow.portalId !== null) {
      set.status = 404;
      return { error: 'Transfer has expired' };
    }
    // An added file is served under the rules of the transfer it was
    // added to: gone when that is gone, behind its password.
    const transferRow = ownRow.parentId ? await getCompletedValidTransfer(ownRow.parentId) : ownRow;
    if (!transferRow) {
      set.status = 404;
      return { error: 'Transfer has expired' };
    }
    const isLiveProtected =
      transferRow.isCompleted &&
      new Date(transferRow.expiresAt) > new Date() &&
      transferRow.passwordHash !== null;
    if (isLiveProtected) {
      const headerToken = request.headers.get('x-transfer-token');
      if (!headerToken || !(await verifyDownloadToken(headerToken, transferRow.id))) {
        set.status = 401;
        return { error: 'Password verification required' };
      }
    }

    // Atomic claim: gate-check + increment in one UPDATE so a
    // burst of concurrent downloads on a transfer at
    // (max_downloads - 1) can't all pass a stale read and overshoot
    // the cap. A null return collapses "expired / deleted / not
    // completed / cap exhausted" into the same 404 — existence
    // oracle policy.
    const claimed = await claimDownloadSlot(file.id);
    if (claimed === null) {
      set.status = 404;
      return { error: 'Transfer has expired' };
    }

    const presigned = await getPresignedDownloadUrl(file.r2Key, transferRow.expiresAt);

    return {
      downloadUrl: presigned.url,
      expiresAt: presigned.expiresAt.toISOString(),
      size: file.size
    };
  }, {
    params: t.Object({
      id: t.String()
    })
  });
