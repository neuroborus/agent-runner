// Standard-library-only Windows runtime location convention behind the
// startup facade. Importing it does no work. Callers own their error
// vocabulary and any filesystem effects.
import { win32 } from "node:path";

// The default root beneath the existing `LOCALAPPDATA` base, or null when no
// safe canonical absolute drive path is available.
export function resolveWindowsRuntimeLocation(env) {
  const base = env.LOCALAPPDATA;
  if (
    typeof base !== "string" ||
    !/^[a-z]:\\/iu.test(base) ||
    /[\p{Cc}\p{Zl}\p{Zp}]/u.test(base) ||
    win32.resolve(base) !== base
  )
    return null;
  return { path: win32.join(base, "agent-runner", "runtime"), base };
}
