// Standard-library-only runtime location facade, shared with pre-import
// startup. Each call selects the host for the injected platform and returns a
// typed portable result; the runtime caller owns the refusal vocabulary.
import { selectPlatformHost } from "../host.js";
import { resolveWindowsRuntimeLocation } from "../windows/runtime-location/index.js";

// `native` carries the adapter's `{ path, base }`, `unavailable` means no safe
// native base exists, and `portable` leaves the mapping to the caller.
export function resolveNativeRuntimeLocation({
  env = process.env,
  platform = process.platform,
} = {}) {
  if (selectPlatformHost(platform) !== "windows") return { kind: "portable" };
  const location = resolveWindowsRuntimeLocation(env);
  return location === null
    ? { kind: "unavailable" }
    : { kind: "native", location };
}
