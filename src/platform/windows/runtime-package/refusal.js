// Runtime package refusals and their classification of anchor failures.
export const ANCHOR_CODE = "ERR_WINDOWS_FILESYSTEM_ANCHOR";
const CODE = "ERR_WINDOWS_RUNTIME_PACKAGE";
const MESSAGE = "Windows runtime package verification failed.";
const ENTRY_REASONS = new Set([
  "missing",
  "kind",
  "reparse-point",
  "alias",
  "volume",
  "file-system",
  "denied",
  "links",
  "streams",
]);
const SESSION_REASONS = new Set([
  "unavailable",
  "host",
  "protocol",
  "timeout",
  "retirement",
]);

// Only refusals created here receive retirement evidence; any other value,
// including a code-bearing abort reason, is never mutated.
export class PackageRefusal extends Error {}

// `path` is a trusted manifest-relative POSIX path, "" for the root, or null.
export function refusal(reason, path, cause) {
  return Object.assign(new PackageRefusal(MESSAGE, { cause }), {
    code: CODE,
    reason,
    path,
    retirementVerified: null,
  });
}

// A fresh refusal with no cause, so no native path, status or spawn detail
// leaves the adapter.
export const sanitizedRefusal = (reason, path) =>
  Object.assign(new PackageRefusal(MESSAGE), {
    code: CODE,
    reason,
    path,
    retirementVerified: null,
  });

// `Object.is` also recognizes a NaN reason.
export const isAbort = (signal, cause) =>
  signal?.aborted === true && Object.is(cause, signal.reason);

// Maps an anchor failure at `path`. `limit` names the reason an exceeded
// bound carries for this operation. Other failures, including an abort
// reason, pass through for the caller to classify.
export function attributed(cause, path, limit) {
  if (cause?.code !== ANCHOR_CODE) return cause;
  const { reason } = cause;
  if (reason === "limit" && limit !== undefined)
    return refusal(limit, path, cause);
  if (reason === "changed" || ENTRY_REASONS.has(reason))
    return refusal(reason, path, cause);
  return sessionRefusal(cause);
}

export function sessionRefusal(cause) {
  if (cause instanceof PackageRefusal) return cause;
  const reason =
    cause?.code === ANCHOR_CODE && SESSION_REASONS.has(cause.reason)
      ? cause.reason
      : "protocol";
  return refusal(reason, null, cause);
}
