// Standard-library-only Windows location conventions behind the startup
// facade. Importing it does no work. Callers own their error vocabulary and
// any filesystem effects.
import { win32 } from "node:path";

const UNSAFE_PATH = /[\p{Cc}\p{Zl}\p{Zp}]/u;

// The default root beneath the existing `LOCALAPPDATA` base, or null when no
// safe canonical absolute drive path is available.
export function resolveWindowsRuntimeLocation(env) {
  const base = env.LOCALAPPDATA;
  if (
    typeof base !== "string" ||
    !/^[a-z]:\\/iu.test(base) ||
    UNSAFE_PATH.test(base) ||
    win32.resolve(base) !== base
  )
    return null;
  return { path: win32.join(base, "agent-runner", "runtime"), base };
}

export function resolveWindowsUserConfigurationLocation(env, suffix) {
  const base = env.APPDATA;
  if (
    typeof base !== "string" ||
    UNSAFE_PATH.test(base) ||
    !win32.isAbsolute(base) ||
    win32.parse(base).root.length === 1
  )
    return null;
  return win32.join(win32.resolve(base), ...suffix);
}

function resolveBoundedIssuePath(value, maxLength) {
  if (
    typeof value !== "string" ||
    value.length > maxLength ||
    UNSAFE_PATH.test(value) ||
    !win32.isAbsolute(value)
  )
    return null;
  const path = win32.resolve(value);
  return win32.parse(path).root.length < 3 ? null : path;
}

export function resolveWindowsIssueStoreLocation(env, suffix, maxLength) {
  const base = resolveBoundedIssuePath(env.LOCALAPPDATA, maxLength);
  if (base === null) return null;
  return resolveBoundedIssuePath(win32.join(base, ...suffix), maxLength);
}
