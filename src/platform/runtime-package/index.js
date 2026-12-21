// Standard-library-only facade for Windows held-anchor capture, sealed
// stored payload inspection and runtime projection observation. Importing
// it starts no native sessions. Every other host exports null.
import { selectPlatformHost } from "../host.js";
import {
  captureWindowsRuntimePackage,
  inspectWindowsStoredPayload,
  observeWindowsRuntimeProjection,
} from "../windows/runtime-package/index.js";

const windows = selectPlatformHost() === "windows";

export const captureRuntimePackage = windows
  ? captureWindowsRuntimePackage
  : null;
export const inspectStoredPayload = windows
  ? inspectWindowsStoredPayload
  : null;
export const observeRuntimeProjection = windows
  ? observeWindowsRuntimeProjection
  : null;
