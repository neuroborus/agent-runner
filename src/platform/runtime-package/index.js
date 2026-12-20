// Standard-library-only installed runtime package facade. Importing it does
// no work. The explicit host selector chooses the Windows held-anchor capture;
// every other host exports null and keeps descriptor-bound inspection.
import { selectPlatformHost } from "../host.js";
import { captureWindowsRuntimePackage } from "../windows/runtime-package/index.js";

export const captureRuntimePackage =
  selectPlatformHost() === "windows" ? captureWindowsRuntimePackage : null;
