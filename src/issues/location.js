import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

import { resolveNativeIssueStoreLocation } from "../platform/runtime-location/index.js";

import { IssueError, MAX_PATH_LENGTH, safeAbsolutePath } from "./contract.js";

const ISSUE_STORE_SUFFIX = ["agent-runner", "issues"];

function unsafeIssueLocation() {
  return new IssueError("Issue storage requires a safe absolute location.", {
    code: "ERR_UNSAFE_ISSUE_STORE",
  });
}

function locationPath(value) {
  const path = safeAbsolutePath(value);
  if (path === null) throw unsafeIssueLocation();
  return path;
}

// Maps only the private per-user data location; it grants no platform support.
export function resolveIssueStorePath({
  env = process.env,
  homeDirectory,
  platform,
} = {}) {
  const native = resolveNativeIssueStoreLocation({
    env,
    platform,
    suffix: ISSUE_STORE_SUFFIX,
    maxLength: MAX_PATH_LENGTH,
  });
  if (native.kind === "native") return native.path;
  if (native.kind === "unavailable") throw unsafeIssueLocation();
  const home = () => locationPath(homeDirectory ?? env.HOME ?? homedir());
  if (native.platform === "darwin") {
    return locationPath(
      join(home(), "Library", "Application Support", ...ISSUE_STORE_SUFFIX),
    );
  }
  if (native.platform !== "linux") {
    throw new IssueError("Issue storage is unsupported on this platform.", {
      code: "ERR_UNSAFE_ISSUE_STORE",
    });
  }
  // XDG specifies that relative values are ignored.
  const root =
    typeof env.XDG_DATA_HOME === "string" && isAbsolute(env.XDG_DATA_HOME)
      ? locationPath(env.XDG_DATA_HOME)
      : join(home(), ".local", "share");
  return locationPath(join(root, ...ISSUE_STORE_SUFFIX));
}
