// Standard-library-only process facts facade, shared with pre-import startup.
// The explicit host selector chooses the Linux or Windows implementation.
import { selectPlatformHost } from "../host.js";
import * as linux from "../linux/process-facts/index.js";
import * as windows from "../windows/process-facts/index.js";

const facts = selectPlatformHost() === "windows" ? windows : linux;

export const {
  compareBootEvidence,
  processIsAlive,
  readProcessChildren,
  readProcessIdentity,
  readProcessNamespace,
} = facts;

// The pure Windows owner wire predicate is exported on every host.
export { isWindowsProcessIdentity } from "../windows/process-facts/index.js";
