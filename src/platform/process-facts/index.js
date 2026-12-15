// Standard-library-only process facts facade, shared with pre-import startup.
// Static selection: only the Linux implementation exists.
export {
  processIsAlive,
  readProcessChildren,
  readProcessIdentity,
  readProcessNamespace,
} from "../linux/process-facts/index.js";
