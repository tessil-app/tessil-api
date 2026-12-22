/**
 * An error as one line for a log. A failed query's own message lists its
 * parameters (email addresses, token hashes), so only what the database
 * said about it is kept.
 */
export function errorSummary(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  if (!isQueryError(err)) return err.message;
  const cause = err.cause as { message?: string; code?: string; constraint_name?: string } | undefined;
  const parts = [cause?.code, cause?.constraint_name ?? cause?.message].filter(Boolean);
  return `Failed query (${parts.join(", ") || "no detail"})`;
}

/** The stack without its first lines, which repeat the message. */
export function errorStack(err: unknown): string {
  if (!(err instanceof Error) || !err.stack) return "";
  if (!isQueryError(err)) return err.stack;
  return err.stack.split("\n").filter((line) => /^\s+at /.test(line)).join("\n");
}

function isQueryError(err: Error): boolean {
  return "query" in err && "params" in err;
}
