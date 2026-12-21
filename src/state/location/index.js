import { homedir } from "node:os";
import { isAbsolute, resolve } from "node:path";

// Standard-library-only location mapping shared with pre-import startup.
// Callers own their error vocabulary and any filesystem effects.
export function resolveStateLocation(options) {
  return resolveStateLocationDecision(options)?.path ?? null;
}

// The default root and the existing base it is prepared beneath: the
// resolved absolute `XDG_STATE_HOME`, or else the resolved home directory.
export function resolveStateLocationDecision({
  env = process.env,
  homeDirectory = homedir(),
} = {}) {
  const xdg =
    typeof env?.XDG_STATE_HOME === "string" && isAbsolute(env.XDG_STATE_HOME)
      ? env.XDG_STATE_HOME
      : null;
  if (xdg !== null) {
    const base = resolve(xdg);
    return { path: resolve(base, "agent-runner"), base };
  }
  if (typeof homeDirectory !== "string" || !isAbsolute(homeDirectory))
    return null;
  const base = resolve(homeDirectory);
  return { path: resolve(base, ".local", "state", "agent-runner"), base };
}
