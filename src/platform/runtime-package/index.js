// Standard-library-only installed runtime package facade. Importing it does
// no work. The explicit host selector chooses the Windows held-anchor capture
// and sealed stored payload inspection; every other host exports null and
// keeps descriptor-bound inspection.
import { selectPlatformHost } from "../host.js";
import {
  captureWindowsRuntimePackage,
  inspectWindowsStoredPayload,
} from "../windows/runtime-package/index.js";

const windows = selectPlatformHost() === "windows";

export const captureRuntimePackage = windows
  ? captureWindowsRuntimePackage
  : null;
export const inspectStoredPayload = windows
  ? inspectWindowsStoredPayload
  : null;
