# Tessil API

[![CI](https://github.com/tessil-app/tessil-api/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tessil-app/tessil-api/actions/workflows/ci.yml)

Backend API for Tessil - a secure, end-to-end encrypted file sharing service.

## Status

In production. [tessil.app](https://tessil.app) runs on this API, deployed from `main`: a merge to `main` deploys. Development continues on branches.

## Features

- File upload and download with presigned URLs
- End-to-end encryption (keys never touch the server)
- Optional password protection for transfers
- Automatic file expiration (1, 6, 12, 24, or 72 hours)
- Magic byte validation for file type verification
- Rate limiting for security

## Tech Stack

- [Bun](https://bun.sh/) - JavaScript runtime
- [Elysia](https://elysiajs.com/) - Web framework
- [Drizzle ORM](https://orm.drizzle.team/) - Database ORM
- PostgreSQL - Database
- Redis - Rate limiting (optional, falls back to in-memory)
- Cloudflare R2 - Object storage (accessed via presigned URLs)

## Prerequisites

- [Bun](https://bun.sh/) v1.0 or higher
- PostgreSQL database
- Redis (recommended for production)

## Environment Variables

Create a `.env` file in the root directory:

```env
# Required - Database
DATABASE_URL=postgresql://user:password@localhost:5432/tessil

# Required - Cloudflare R2 (object storage)
R2_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com
R2_ACCESS_KEY_ID=...
R2_SECRET_ACCESS_KEY=...
R2_BUCKET_NAME=tessil

# Optional - Rate limiting (falls back to in-memory if not set)
REDIS_URL=redis://localhost:6379

# Optional - Defaults shown
CORS_ORIGINS=http://localhost:5173
PORT=3000
MAX_FILE_SIZE=1073741824
```

### Redis for Rate Limiting

Rate limiting uses Redis when `REDIS_URL` is set, with automatic fallback to in-memory for development. For production, Redis is recommended because:

- Rate limits persist across server restarts
- Works with multiple API instances (load balancing)
- Automatic cleanup of expired entries

Install Redis on your server or use a managed service like Upstash.

## Installation

```bash
# Install dependencies
bun install

# Run database migrations
bun run db:migrate

# Start development server
bun run dev
```

The API will be available at `http://localhost:3000`.

## Tests

Unit tests run in-process; integration tests require a disposable Postgres database (the harness truncates all tables between tests).

```bash
# One-time: create a dedicated test database
createdb tessildb_test

# Run the full suite
TEST_DATABASE_URL=postgresql://user:password@localhost:5432/tessildb_test bun test
```

`TEST_DATABASE_URL` must differ from `DATABASE_URL` - the harness refuses to run otherwise. R2 calls are stubbed; no network I/O.

For the magic-link auth flow, run the out-of-process smoke script (requires the dev API running):

```bash
bun run dev               # in one shell
bun run auth:smoke        # in another
```

## API Endpoints

### Upload

- `POST /api/upload/create-transfer` - Create a new transfer
- `POST /api/upload/request-upload-url` - Request a presigned R2 upload URL for a file
- `POST /api/upload/complete` - Mark a transfer as complete
- `POST /api/upload/abort` - Abort an in-progress transfer

### Validate

- `POST /api/validate` - Validate file type by magic bytes

### Download

- `GET /api/download/transfer/:id` - Get transfer metadata
- `POST /api/download/transfer/:id/verify` - Verify password for protected transfers
- `GET /api/download/file/:id/url` - Get a presigned download URL for a file

### Health

- `GET /health` - Service health check

## Security model

This is the server half. The encryption itself is in
[tessil-web](https://github.com/tessil-app/tessil-web#security-model); the server is built
so that it never needs a key.

### What the API handles

- **Metadata only.** File bytes never pass through the API. The browser uploads to and
  downloads from object storage with short-lived signed addresses
  ([`src/routes/upload.routes.ts`](https://github.com/tessil-app/tessil-api/blob/main/src/routes/upload.routes.ts),
  [`src/routes/download.routes.ts`](https://github.com/tessil-app/tessil-api/blob/main/src/routes/download.routes.ts)).
- **What is stored.** Every column is in [`src/db/schema.ts`](https://github.com/tessil-app/tessil-api/blob/main/src/db/schema.ts). For a
  transfer: an ID, creation and expiry times, a download count and limit, and whether it is
  finished. For a file: the encrypted name, its nonces, its size and the content type the
  browser reported. Names, titles, and a form's questions and answers arrive encrypted and
  are stored as they arrive.
- **No key.** The transfer key lives in the link after the `#` and is never sent. An account
  with a vault stores each transfer key wrapped under a vault key the server does not have.

### The transfer password

The password is not sent to the server. The browser derives two things from it (Argon2id,
then HKDF): a verifier, and a key that wraps the transfer key inside the link. The API
receives only the verifier, stores an Argon2id hash of it, and checks it before it hands out
download addresses ([`verifyTransferPassword` in `src/services/file.service.ts`](https://github.com/tessil-app/tessil-api/blob/main/src/services/file.service.ts),
[`src/auth/downloadTokens.ts`](https://github.com/tessil-app/tessil-api/blob/main/src/auth/downloadTokens.ts)). The verifier cannot be
turned into the wrapping key. So the password does two jobs: it gates downloads here, and it
locks the key in the link in the browser. Transfers made before this scheme sent the
password itself; they are still accepted and still hashed.

### What the server could still learn or do

- It sees sizes, counts, times and content types, and, for an account, the email address
  and sign-in records. Addresses are turned into a keyed fingerprint for rate limiting and
  are not stored ([`src/auth/ipContextPlugin.ts`](https://github.com/tessil-app/tessil-api/blob/main/src/auth/ipContextPlugin.ts)).
- It can delete or withhold what it stores. It cannot read it.
- The API does not serve the website's code. Whoever serves that code could change it; see
  "What you still have to trust" in the tessil-web README.
- No independent audit has been done yet.

Report a vulnerability: [SECURITY.md](SECURITY.md).

## Author

Built by Jimmy Verburgt. Contact via [jimmyverburgt@gmail.com](mailto:jimmyverburgt@gmail.com) or [GitHub](https://github.com/VerburgtJimmy).

## License

Copyright © 2024–2026 Jimmy Verburgt.

Source code is licensed under the **GNU Affero General Public
License v3.0** - see [LICENSE](LICENSE) for the full text. AGPL-3.0
is a strong copyleft license: anyone who runs a modified version
of Tessil as a network service must make the source of their
modifications available to users of that service.

The **Tessil name, logo, and visual identity are trademarks**
and are **not** licensed under AGPL - see [TRADEMARK.md](TRADEMARK.md)
for what you can and cannot do with the brand. Forks must rename
and re-brand before being run as a service.
