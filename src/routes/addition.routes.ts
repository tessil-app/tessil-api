import { Elysia, t } from 'elysia';
import { ADD_TOKEN_BYTES, addTokenMatches, createAddition, getCompletedValidTransfer } from '../services/file.service';
import { checkIpRateLimit, checkRateLimit, rateLimiters } from '../services/ratelimit.service';
import { resolveCaps } from '../config/tiers';
import { findUserById } from '../auth/users';
import { ipContextPlugin } from '../auth/ipContextPlugin';
import { verifyDownloadToken } from '../auth/downloadTokens';

const NANOID_PATTERN = /^[A-Za-z0-9_-]{21}$/;
const NOT_FOUND = { error: 'Transfer not found or has expired' };

function decodeToken(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const bytes = new Uint8Array(Buffer.from(input, 'base64url'));
  return bytes.length === ADD_TOKEN_BYTES ? bytes : null;
}

// Adding files to someone else's transfer. See ADR-0018.
export const additionRoutes = new Elysia({ prefix: '/api/transfers' })
  .use(ipContextPlugin)
  // Start an addition. The files then go through /api/upload as usual.
  .post('/:id/additions', async ({ params, body, ipContext, request, set }) => {
    if (!NANOID_PATTERN.test(params.id)) {
      set.status = 404;
      return NOT_FOUND;
    }
    const perSource = await checkIpRateLimit(ipContext, rateLimiters.additionPerSource);
    if (!perSource.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(perSource.resetIn);
      return { error: 'Too many uploads from here. Try again later.' };
    }

    // The token shows the caller holds the link, not just the ID. A wrong
    // token, a transfer that takes no files and an unknown one look the same.
    const transfer = await getCompletedValidTransfer(params.id);
    const token = decodeToken(body.addToken);
    if (!transfer || !token || !addTokenMatches(transfer, token) || transfer.userId === null) {
      set.status = 404;
      return NOT_FOUND;
    }
    const owner = await findUserById(transfer.userId);
    const caps = resolveCaps(owner && !owner.deletedAt ? owner : null);
    if (!caps.twoWayTransfers) {
      set.status = 403;
      return { error: 'This transfer is not accepting files right now.', code: 'transfer_not_accepting' };
    }
    if (transfer.passwordHash !== null) {
      const headerToken = request.headers.get('x-transfer-token');
      if (!headerToken || !(await verifyDownloadToken(headerToken, transfer.id))) {
        set.status = 401;
        return { error: 'Password verification required' };
      }
    }

    const perTransfer = await checkRateLimit(transfer.id, rateLimiters.additionPerTransfer);
    if (!perTransfer.allowed) {
      set.status = 429;
      set.headers['Retry-After'] = String(perTransfer.resetIn);
      return { error: 'This transfer is receiving a lot of uploads. Try again later.' };
    }

    const addition = await createAddition(transfer);
    set.status = 201;
    return {
      transferId: addition.id,
      expiresAt: addition.expiresAt.toISOString(),
      maxFileSize: caps.maxFileSize,
      maxTotalSize: caps.maxTransferSize,
    };
  }, {
    params: t.Object({ id: t.String() }),
    body: t.Object({ addToken: t.String({ maxLength: 64 }) }),
  });
