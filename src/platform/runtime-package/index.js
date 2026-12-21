// Standard-library-only facade for two read-only runtime observations.
// Importing it starts no native sessions.
import { selectPlatformHost } from "../host.js";
import {
  captureWindowsRuntimePackage,
  observeWindowsRuntimeProjection,
} from "../windows/runtime-package/index.js";

const host = selectPlatformHost();
export const captureRuntimePackage =
  host === "windows" ? captureWindowsRuntimePackage : null;
export const observeRuntimeProjection =
  host === "windows" ? observeWindowsRuntimeProjection : null;
