import {
  assertDeclaredContent,
  assertDependencyClosure,
  assertDependencyMetadata,
  assertRootMetadata,
  digest,
  parseManifest,
  RuntimePayloadError,
} from "./contract.js";

const MANIFEST = "release-manifest.json";

// `path` is manifest-relative POSIX, "" for the package root, or null.
function refusal(reason, path, retirementVerified, cause) {
  return Object.assign(
    new RuntimePayloadError("Installed runtime package verification failed.", {
      cause,
    }),
    { reason, path, retirementVerified },
  );
}

// Validate the detached bytes from one retired held-anchor capture.
export async function captureVerifiedPayload(rootPath, { capture, signal }) {
  let parsed;
  let captured;
  try {
    captured = await capture(rootPath, {
      signal,
      declare: (bytes) => (parsed = parseManifest(bytes)).files,
    });
  } catch (cause) {
    if (signal?.aborted && Object.is(cause, signal.reason)) throw cause;
    if (cause?.code !== "ERR_WINDOWS_RUNTIME_PACKAGE") throw cause;
    throw refusal(cause.reason, cause.path, cause.retirementVerified, cause);
  }
  const { files, retirementVerified } = captured;
  const refuse = (reason, path, cause) =>
    refusal(reason, path, retirementVerified, cause);
  if (
    digest(captured.manifestBytes) !== parsed.id ||
    (captured.payloadId !== undefined && captured.payloadId !== parsed.id)
  )
    throw refuse("changed", MANIFEST);
  for (const [path, entry] of parsed.files)
    try {
      assertDeclaredContent(entry, files.get(path));
    } catch (cause) {
      throw refuse("content", path, cause);
    }
  const metadataFile = (slot) =>
    slot ? `${slot}/package.json` : "package.json";
  const check = (slot, assertion) => {
    try {
      assertion();
    } catch (cause) {
      throw refuse("metadata", metadataFile(cause?.slot ?? slot), cause);
    }
  };
  const readMetadata = (slot) => {
    let value;
    try {
      value = JSON.parse(files.get(metadataFile(slot)).toString());
    } catch {
      // The parser message can quote untrusted bytes; keep no cause.
      throw refuse("metadata", metadataFile(slot));
    }
    if (value === null || typeof value !== "object" || Array.isArray(value))
      throw refuse("metadata", metadataFile(slot));
    return value;
  };
  const metadata = readMetadata("");
  check("", () => assertRootMetadata(parsed, metadata));
  const packages = new Map([["", metadata]]);
  for (const dependency of parsed.manifest.dependencies) {
    const value = readMetadata(dependency.path);
    check(dependency.path, () => assertDependencyMetadata(dependency, value));
    packages.set(dependency.path, value);
  }
  check("", () => assertDependencyClosure(packages));
  return {
    id: parsed.id,
    manifest: parsed.manifest,
    manifestBytes: captured.manifestBytes,
    files,
    metadata,
    retirementVerified,
  };
}
