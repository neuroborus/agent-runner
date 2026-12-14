import { closeSync, constants, fstatSync, openSync } from "node:fs";

import { recoverClaudeStorage } from "../../src/agents/claude/index.js";
import {
  mountDevice,
  readMountId,
} from "../../src/agents/claude/storage-mounts.js";
import {
  createProviderRegistry,
  PROVIDER_REGISTRY,
} from "../../src/agents/index.js";

// Existing fixtures keep the default removal without the ambient mount table.
export function unavailableTopology() {
  throw new Error("Fixture mount table is unavailable.");
}

export const UNAVAILABLE_STORAGE_EVIDENCE = Object.freeze({
  readTopology: unavailableTopology,
});

// Encodes a filesystem path as a mountinfo field.
export function mountPath(path) {
  return path.replace(
    /[\\ \t\n]/gu,
    (character) => `\\${character.charCodeAt(0).toString(8).padStart(3, "0")}`,
  );
}

export function mountRow(id, root, point, device, type = "ext4") {
  const fields = [id, 1, device, mountPath(root), mountPath(point)];
  return `${fields.join(" ")} rw - ${type} none rw\n`;
}

// One synthetic root row names the directory's actual descriptor mount.
export function provingTopology(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY);
  try {
    const { dev } = fstatSync(fd, { bigint: true });
    return `${readMountId(fd)} 1 ${mountDevice(dev)} / / rw - ext4 none rw\n`;
  } finally {
    closeSync(fd);
  }
}

export function claudeRecoveryProviders(evidence) {
  const { resources: _resources, ...codex } = PROVIDER_REGISTRY.get("codex");
  const claude = PROVIDER_REGISTRY.get("claude");
  return createProviderRegistry([
    codex,
    {
      ...claude,
      resources: {
        ...claude.resources,
        recover: (request) => recoverClaudeStorage(request, evidence),
      },
    },
  ]);
}
