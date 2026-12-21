// Standard-library-only location facade, shared with pre-import startup.
// Callers own their portable mappings and refusal vocabulary.
import { selectPlatformHost } from "../host.js";
import {
  resolveWindowsIssueStoreLocation,
  resolveWindowsRuntimeLocation,
  resolveWindowsUserConfigurationLocation,
} from "../windows/runtime-location/index.js";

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

// User locations return a native path, a refusal, or the original platform
// for the caller's portable mapping.
function resolveNativeUserLocation(platform, resolveWindowsPath) {
  if (selectPlatformHost(platform) !== "windows")
    return { kind: "portable", platform };
  const path = resolveWindowsPath();
  return path === null ? { kind: "unavailable" } : { kind: "native", path };
}

export function resolveNativeUserConfigurationLocation({
  env = process.env,
  platform = process.platform,
  suffix,
}) {
  return resolveNativeUserLocation(platform, () =>
    resolveWindowsUserConfigurationLocation(env, suffix),
  );
}

export function resolveNativeIssueStoreLocation({
  env = process.env,
  platform = process.platform,
  suffix,
  maxLength,
}) {
  return resolveNativeUserLocation(platform, () =>
    resolveWindowsIssueStoreLocation(env, suffix, maxLength),
  );
}
