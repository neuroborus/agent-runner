import { join, resolve, sep } from "node:path";

// Plain schema-2 runtime projections that differ only in their owner records.
// They import only `node:` built-ins, so a historical runtime-selection reader
// can load them directly. Runtime paths are absolute on every host.
const rootPath = join(resolve(sep), "payloads", "a");
const ACTIVE = Object.freeze({
  payloadId: "a".repeat(64),
  rootPath,
  executablePath: join(rootPath, "bin/agent-run.js"),
  nodePath: join(resolve(sep), "node", "bin", "node"),
  nodeVersion: "v24.1.0",
  nodeIdentity: { dev: "1", ino: "2", size: "3", mtimeNs: "4", ctimeNs: "5" },
});
const USER_ID = "22222222-2222-4222-8222-222222222222";

export const USER_FREE_PROJECTION = Object.freeze({
  schemaVersion: 2,
  revision: 2,
  lastOperation: `admit:${USER_ID}`,
  active: ACTIVE,
  activeOperation: null,
  pending: null,
  pendingOperation: null,
  users: [],
});

export const WINDOWS_USER_PROJECTION = Object.freeze({
  ...USER_FREE_PROJECTION,
  users: [
    {
      id: USER_ID,
      runtime: ACTIVE,
      kind: "cli",
      owner: {
        pid: 101,
        hostname: "fixture-host",
        processIdentity: {
          bootId: "00000001-66bc-0000-0000-000000000007",
          startTicks: "133000000000000000",
        },
        namespace: null,
      },
    },
  ],
});
