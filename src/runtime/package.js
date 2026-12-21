import { inspectRuntimeCandidate } from "./candidate.js";

// Read-only verification of the on-disk installation. Hosts without a held
// capture return the existing candidate projection.
export async function inspectInstalledRuntimePackage(
  rootPath,
  { signal, capturePackage } = {},
) {
  const capture =
    capturePackage ??
    (await import("../platform/runtime-package/index.js"))
      .captureRuntimePackage;
  if (capture === null) return inspectRuntimeCandidate(rootPath);
  const { captureVerifiedPayload } = await import("./capture.js");
  const { id, manifest, metadata, retirementVerified } =
    await captureVerifiedPayload(rootPath, { capture, signal });
  return { payloadId: id, manifest, metadata, retirementVerified };
}
