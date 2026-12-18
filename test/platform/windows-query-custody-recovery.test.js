import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { win32 } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";

import { QUERY_CUSTODY_JOURNAL_SCRIPT } from "../../src/platform/windows/query-custody-journal.js";
import { QUERY_RECOVERY_SCRIPT } from "../../src/platform/windows/query-custody-recovery-host.js";
import { recoverReleasedQueryCustody } from "../../src/platform/windows/query-custody.js";
import { APP_CONTAINER_KEY } from "../../src/platform/windows/query-storage.js";
import {
  observeNativeHost,
  runFixtureScript,
} from "../support/windows/index.js";

const account = "S-1-5-21-1-2-3-1000";
const name = `runnerquery${"a".repeat(32)}`;
const sid = "S-1-15-2-1-2-3-4-5-6-7";
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const line = (record) => JSON.stringify(record) + "\n";
const header = "Agent Runner sealed query custody 1\n";

function recoveryRequest(prefixSha256) {
  return { account, name, sid, prefixSha256, registryContinuityVerified: true };
}

function acknowledgement({ prefixSha256, intentSha256 }) {
  return { type: "acknowledge-recovery", prefixSha256, intentSha256 };
}

const local = "C:\\Users\\operator\\AppData\\Local";
const bootId = "00000001-66bc-0000-0000-000000000001";
const directory = (path, id) => ({
  path,
  kind: "directory",
  volume: "0000000000000001",
  fileId: id.toString(16).padStart(32, "0"),
  creationTime: "100",
  links: "1",
});

const filesystem = { pid: 36, bootId, startTicks: "200" };

function releaseRows(version = 1) {
  const common = {
    version,
    name,
    sid,
    account,
    local,
    localBinding: directory(local, 1),
    priorAbsent: true,
    ...(version === 2 && { filesystem: null }),
  };
  const root = win32.join(local, "Packages", name);
  const registry = (path, subkeys, values) => ({
    path: `\\REGISTRY\\USER\\${account}\\${APP_CONTAINER_KEY}\\${path}`,
    lastWrite: "100",
    subkeys,
    values,
  });
  const evidence = {
    keys: {
      mapping: {
        ...registry(`Mappings\\${sid}`, 1, 2),
        display: name,
        moniker: name,
      },
      "mapping-children": registry(`Mappings\\${sid}\\Children`, 0, 0),
      "registry-name": registry(`Storage\\${name}`, 1, 0),
      "registry-children": registry(`Storage\\${name}\\Children`, 0, 0),
    },
    folders: { [name]: directory(root, 2) },
    registrationWindow: { start: "99", end: "101" },
    storageChildren: [
      "",
      "INetCache",
      "INetCookies",
      "INetHistory",
      "Temp",
    ].map((child, index) =>
      directory(win32.join(root, "AC", child), index + 3),
    ),
  };
  const registered = { ...common, phase: "registered", evidence };
  const host = { pid: 40, bootId, startTicks: "201" };
  const control = { pid: 48, bootId, startTicks: "203" };
  const primary = {
    pid: 44,
    bootId,
    startTicks: "202",
    jobMembership: "sole-suspended-primary",
    policy: {
      mode: "lpac",
      packageSid: sid,
      capability: "registryRead",
      optOutProof: "token-information",
    },
  };
  const rows = [
    { ...common, phase: "registering", evidence: null, launch: null },
    { ...registered, launch: null },
    { ...registered, launch: { host, control: null, primary: null } },
    { ...registered, launch: { host, control, primary: null } },
    { ...registered, launch: { host, control, primary } },
  ];
  if (version === 2) {
    rows.splice(2, 0, { ...registered, launch: null });
    for (const row of rows.slice(2)) row.filesystem = filesystem;
  }
  return rows;
}

const rows = releaseRows();
const prefix = header + rows.map(line).join("");
const request = recoveryRequest(sha256(prefix));
const intentRow = line({
  type: "recovery-delete-intent",
  version: 1,
  prefixSha256: request.prefixSha256,
  processes: { host: "absent", control: "replaced", primary: "exited" },
});
const completion = {
  type: "recovery-complete",
  version: 1,
  account,
  name,
  sid,
  prefixSha256: request.prefixSha256,
  intentSha256: sha256(intentRow),
};
const checkpoint = { ...completion, intentRow };
const completeJournal = prefix + intentRow + line(completion);
const observations = {
  host: { openError: 87 },
  control: { creationTime: "404" },
  primary: { creationTime: "202", wait: 0 },
};

// Each connection injects the native observations and records effects. A
// failed flush leaves complete bytes visible without updating durable bytes.
function custody({
  version = 1,
  release = version === 1
    ? prefix
    : header + releaseRows(version).map(line).join(""),
  journal = release,
  durable = journal,
  resources = "intact",
} = {}) {
  const inputRequest = recoveryRequest(sha256(release));
  const legacyIntent = JSON.parse(intentRow);
  const expectedIntent =
    version === 1
      ? intentRow
      : line({
          ...legacyIntent,
          version,
          prefixSha256: inputRequest.prefixSha256,
          processes: { ...legacyIntent.processes, filesystem: "exited" },
        });
  const expectedCompletion = {
    ...completion,
    version,
    prefixSha256: inputRequest.prefixSha256,
    intentSha256: sha256(expectedIntent),
  };
  const expectedCheckpoint = {
    ...expectedCompletion,
    intentRow: expectedIntent,
  };
  const nativeObservations =
    version === 1
      ? observations
      : {
          ...observations,
          filesystem: { creationTime: filesystem.startTicks, wait: 0 },
        };
  const effects = [];
  async function connect({
    input = inputRequest,
    boot = { build: 26300, bootSequence: 1 },
    processes = nativeObservations,
    interrupt,
    publication = expectedCheckpoint,
    acknowledge = () => undefined,
  } = {}) {
    function start() {
      const child = new EventEmitter();
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      let closed = false;
      function close(code) {
        if (closed) return;
        closed = true;
        child.stdout.end();
        child.emit("close", code, null);
      }
      const send = (frame) => child.stdout.write(line(frame));
      child.stdin.on("data", (chunk) => {
        const message = JSON.parse(
          chunk.toString().trimEnd().split("\n").at(-1),
        );
        if (message.recovery !== undefined) {
          assert.deepEqual(message.recovery, input);
          send({
            type: "recovery-journal",
            text: journal,
            account,
            sid,
            local,
            localBinding: rows[0].localBinding,
            boot,
          });
          return;
        }
        switch (message.type) {
          case "inspect-recovery":
            effects.push("inspect");
            if (resources === "witness-remains") {
              send({ type: "refused", stage: "profile-witness", status: 183 });
              close(2);
              return;
            }
            if (resources === "partial" || resources === "drifted") {
              send({ type: "refused", stage: "profile-inventory" });
              close(2);
              return;
            }
            send({
              type: "recovery-inspected",
              absent: resources === "absent",
              processes:
                resources !== "absent"
                  ? processes
                  : version === 1
                    ? null
                    : { filesystem: processes.filesystem },
            });
            return;
          case "persist-recovery-intent":
          case "persist-recovery-completion": {
            const intent = message.type === "persist-recovery-intent";
            const phase = intent ? "intent" : "completion";
            const row = intent ? expectedIntent : line(expectedCompletion);
            assert.equal(message.row, row);
            if (!journal.endsWith(row)) {
              effects.push("write-" + phase);
              journal += row;
            }
            effects.push("flush-" + phase);
            if (interrupt === phase) {
              close(2);
              return;
            }
            durable = journal;
            send({ type: `recovery-${phase}-durable` });
            return;
          }
          case "delete-released-profile":
            assert.equal(durable, release + expectedIntent);
            assert.equal(resources, "intact");
            effects.push("delete");
            resources = "absent";
            send({ type: "recovery-deleted" });
            return;
          case "publish-recovery":
            assert.equal(resources, "absent");
            assert.equal(
              durable,
              release + expectedIntent + line(expectedCompletion),
            );
            effects.push("publish");
            if (interrupt === "publish") close(2);
            else send(publication);
            return;
          case "acknowledge-recovery":
            assert.deepEqual(message, acknowledgement(expectedCheckpoint));
            effects.push("clear");
            journal = durable = header;
            send({ type: "recovery-acknowledged" });
            return;
          default:
            assert.fail("Recovery attempted an unexpected operation.");
        }
      });
      child.stdin.once("end", () => close(0));
      return child;
    }

    return recoverReleasedQueryCustody(input, acknowledge, {
      start,
      resolveHost: () => ({ path: "powershell.exe", env: {} }),
    });
  }
  return {
    connect,
    effects,
    get state() {
      return { journal, durable, resources };
    },
  };
}

test("recovery requires the exact release and supported boot before inspection", async () => {
  const changedRows = structuredClone(rows);
  changedRows[4].launch.primary.policy.mode = "appcontainer";
  const changedPolicy = header + changedRows.map(line).join("");
  const outOfOrder =
    header + [0, 1, 3, 2, 4].map((index) => line(rows[index])).join("");
  const duplicateField = prefix.replace(
    '"version":1',
    '"version":0,"version":1',
  );
  for (const { journal = prefix, options, stage = "profile-journal" } of [
    { options: { input: recoveryRequest(sha256("wrong prefix")) } },
    {
      journal: changedPolicy,
      options: { input: recoveryRequest(sha256(changedPolicy)) },
    },
    {
      journal: outOfOrder,
      options: { input: recoveryRequest(sha256(outOfOrder)) },
    },
    {
      journal: duplicateField,
      options: { input: recoveryRequest(sha256(duplicateField)) },
    },
    { journal: prefix + intentRow.trimEnd() },
    {
      journal: completeJournal.replace(
        completion.intentSha256,
        sha256("wrong intent"),
      ),
    },
    { options: { boot: null }, stage: "profile-retirement" },
    {
      options: { boot: { build: 26300, bootSequence: 2 } },
      stage: "profile-retirement",
    },
  ]) {
    const host = custody({ journal });
    await assert.rejects(host.connect(options), { stage });
    assert.deepEqual(host.effects, []);
    assert.deepEqual(host.state, {
      journal,
      durable: journal,
      resources: "intact",
    });
  }
});

test("recovery refuses live or unknown generations and resource drift", async () => {
  for (const {
    journal = prefix,
    resources = "intact",
    processes,
    stage = "profile-retirement",
    nativeStatus,
  } of [
    {
      processes: {
        ...observations,
        primary: { creationTime: "202", wait: 258 },
      },
    },
    { processes: { ...observations, host: { openError: 5 } } },
    { processes: { ...observations, control: { creationTime: "0" } } },
    { resources: "absent" },
    {
      journal: prefix + intentRow,
      resources: "partial",
      stage: "profile-inventory",
    },
    {
      journal: prefix + intentRow,
      resources: "drifted",
      stage: "profile-inventory",
    },
    {
      journal: completeJournal,
      resources: "witness-remains",
      stage: "profile-witness",
      nativeStatus: 183,
    },
    { journal: completeJournal },
  ]) {
    const host = custody({ journal, resources });
    await assert.rejects(host.connect({ processes }), {
      stage,
      ...(nativeStatus === undefined ? {} : { nativeStatus }),
    });
    assert.deepEqual(host.effects, ["inspect"]);
    assert.deepEqual(host.state, { journal, durable: journal, resources });
  }
});

test("intent replay needs fresh proof and a durable flush before deletion", async () => {
  const host = custody();
  await assert.rejects(host.connect({ interrupt: "intent" }), {
    stage: "recovery-intent-durable",
  });
  assert.deepEqual(host.effects.splice(0), [
    "inspect",
    "write-intent",
    "flush-intent",
  ]);
  assert.deepEqual(host.state, {
    journal: prefix + intentRow,
    durable: prefix,
    resources: "intact",
  });
  await assert.rejects(
    host.connect({ processes: { ...observations, host: { openError: 5 } } }),
    { stage: "profile-retirement" },
  );
  assert.deepEqual(host.effects.splice(0), ["inspect"]);
  assert.equal(host.state.durable, prefix);
  assert.deepEqual(
    await host.connect({ acknowledge: acknowledgement }),
    checkpoint,
  );
  assert.deepEqual(host.effects, [
    "inspect",
    "flush-intent",
    "delete",
    "write-completion",
    "flush-completion",
    "publish",
    "clear",
  ]);
  assert.deepEqual(host.state, {
    journal: header,
    durable: header,
    resources: "absent",
  });
});

test("completion replay flushes before publication and needs exact acknowledgement", async () => {
  const host = custody({ journal: prefix + intentRow, resources: "absent" });
  await assert.rejects(host.connect({ interrupt: "completion" }), {
    stage: "recovery-completion-durable",
  });
  assert.deepEqual(host.effects.splice(0), [
    "inspect",
    "flush-intent",
    "write-completion",
    "flush-completion",
  ]);
  assert.deepEqual(host.state, {
    journal: completeJournal,
    durable: prefix + intentRow,
    resources: "absent",
  });

  const replay = ["inspect", "flush-completion", "publish"];
  await assert.rejects(host.connect({ interrupt: "publish" }), {
    stage: "recovery-complete",
  });
  assert.deepEqual(host.effects.splice(0), replay);
  assert.equal(host.state.durable, completeJournal);
  await assert.rejects(
    host.connect({
      publication: { ...checkpoint, intentRow: intentRow.trimEnd() },
      acknowledge: assert.fail,
    }),
    { stage: "recovery-complete" },
  );
  assert.deepEqual(host.effects.splice(0), replay);
  for (const reply of [
    undefined,
    { ...acknowledgement(checkpoint), intentSha256: sha256("wrong intent") },
  ]) {
    await assert.rejects(
      host.connect({
        acknowledge(received) {
          assert.deepEqual(received, checkpoint);
          return reply;
        },
      }),
      { stage: "recovery-acknowledged" },
    );
    assert.deepEqual(host.effects.splice(0), replay);
    assert.equal(host.state.journal, completeJournal);
  }
  assert.deepEqual(
    await host.connect({ acknowledge: acknowledgement }),
    checkpoint,
  );
  assert.deepEqual(host.effects, [...replay, "clear"]);
});

test("a new recovery deletes only after its intent is durable", async () => {
  const host = custody();
  await assert.rejects(host.connect(), { stage: "recovery-acknowledged" });
  assert.deepEqual(host.effects, [
    "inspect",
    "write-intent",
    "flush-intent",
    "delete",
    "write-completion",
    "flush-completion",
    "publish",
  ]);
  assert.deepEqual(host.state, {
    journal: completeJournal,
    durable: completeJournal,
    resources: "absent",
  });
});

test("v2 recovery binds the filesystem generation across release and replay", async () => {
  for (const corrupt of [
    (rows) => {
      rows[2].filesystem = null;
    },
    (rows) => {
      rows[3].filesystem = { ...filesystem, startTicks: "199" };
    },
    (rows) => {
      rows[4].version = 1;
    },
  ]) {
    const rows = releaseRows(2);
    corrupt(rows);
    const host = custody({
      version: 2,
      release: header + rows.map(line).join(""),
    });
    await assert.rejects(host.connect(), { stage: "profile-journal" });
    assert.deepEqual(host.effects, []);
  }
  const release = header + releaseRows(2).map(line).join("");
  const torn = custody({ version: 2, release, journal: release.slice(0, -1) });
  await assert.rejects(torn.connect(), { stage: "profile-journal" });
  assert.deepEqual(torn.effects, []);

  const host = custody({ version: 2 });
  const live = {
    ...observations,
    filesystem: { creationTime: "200", wait: 258 },
  };
  const unproved = { ...observations, filesystem: { openError: 5 } };
  for (const processes of [live, unproved]) {
    await assert.rejects(host.connect({ processes }), {
      stage: "profile-retirement",
    });
  }
  assert.deepEqual(host.effects, ["inspect", "inspect"]);
  await assert.rejects(host.connect({ interrupt: "intent" }), {
    stage: "recovery-intent-durable",
  });
  assert.equal(host.state.resources, "intact");
  await assert.rejects(host.connect({ processes: unproved }), {
    stage: "profile-retirement",
  });
  assert.equal(host.state.resources, "intact");
  await assert.rejects(host.connect(), { stage: "recovery-acknowledged" });
  assert.equal(host.state.resources, "absent");
  await assert.rejects(host.connect({ processes: unproved }), {
    stage: "profile-retirement",
  });
  const result = await host.connect({ acknowledge: acknowledgement });
  assert.equal(result.version, 2);
  assert.equal(JSON.parse(result.intentRow).processes.filesystem, "exited");
  assert.equal(host.effects.filter((effect) => effect === "delete").length, 1);
  assert.equal(host.state.journal, header);
});

test(
  "Windows v2 ordinary retirement requires held custody or verified absence and filesystem exit",
  { skip: process.platform !== "win32" || process.arch !== "x64" },
  async () => {
    const script = String.raw`
param($Reader, $Writer, $Encoding, $State)
Set-StrictMode -Version 2.0
${QUERY_CUSTODY_JOURNAL_SCRIPT}
${QUERY_RECOVERY_SCRIPT}
$Header = $Encoding.GetBytes('Agent Runner sealed query custody 1' + [char]10)
$Zero = [IntPtr]::Zero
$Proof = @{}
$KeyDeletionOrder = @('key')
$OwnedKeys = @{ key = 1 }
$Owned = @{ storage = [IntPtr]1 }
$rows = (ConvertFrom-Json ($Reader.ReadLine())).rows
$Local = $rows[0].local
$LocalBinding = $rows[0].localBinding
$Account = @{ Value = $rows[0].account }
$probe = @{ absent = $false; intent = $null; deletes = 0; clears = 0 }

function Get-BootSequence { return @{ build = 26300; bootSequence = 1 } }
function Get-RecoveryBindings($Record) { return @{} }
function Assert-RecoveryRegistryParents($Bindings) {}
function Get-ProfileEvidence($Record) { return $probe.absent }
function Test-Absent($Evidence) { return $Evidence }
function Assert-ProfileEvidence($Record) {
  if ($probe.absent) { throw 'Fixture profile is absent.' }
}
function Get-RecoveryProcessObservation($Generation) {
  if ($probe.exit -eq 'unproved') { throw 'Fixture process inspection denied.' }
  return @{ creationTime = $Generation.startTicks; wait = $probe.exit }
}
function Write-Record($Record) { $probe.intent = $Record }
function Remove-HeldProfile($Record) {
  if ($null -eq $probe.intent) { throw 'Deletion lacked intent.' }
  $probe.deletes++
  $probe.absent = $true
}
function Clear-ProfileJournal { $probe.clears++ }
function Assert-Refused($Record) {
  try { Remove-Profile $Record } catch { return }
  throw 'Unsafe fixture retirement was accepted.'
}

# Pre-binding retirement can delete only through the original held objects.
Assert-CustodyRows $rows[0..1]
$neverBound = ConvertFrom-Json (ConvertTo-Json -Compress -Depth 16 $rows[1])
Remove-Profile $neverBound
if ($probe.deletes -ne 1 -or $probe.clears -ne 1 -or
    $probe.intent.phase -cne 'deleting' -or $null -ne $probe.intent.filesystem -or
    $null -ne $probe.intent.filesystemExit) { $State.code = 3; return }
Assert-CustodyRows @($rows[0], $rows[1], $neverBound)
$Owned.storage = $Zero
$probe.absent = $false
Assert-Refused $neverBound
$probe.absent = $true
Assert-Refused $rows[1]
Remove-Profile $neverBound
if ($probe.clears -ne 2 -or $probe.deletes -ne 1) { $State.code = 4; return }

# Once bound, live or unavailable exit proof prevents even intent creation.
$Owned.storage = [IntPtr]1
$probe.absent = $false
$probe.intent = $null
Assert-CustodyRows $rows
foreach ($exit in @(258, 'unproved')) {
  $probe.exit = $exit
  Assert-Refused $rows[2]
}
if ($null -ne $probe.intent -or $probe.deletes -ne 1) { $State.code = 5; return }
$probe.exit = 0
Remove-Profile $rows[2]
if ($probe.deletes -ne 2 -or $probe.clears -ne 3 -or
    $probe.intent.filesystemExit -cne 'exited') { $State.code = 6; return }
$State.code = 0
`;
    assert.equal(
      await runFixtureScript(
        observeNativeHost,
        script,
        line({ rows: releaseRows(2).slice(0, 3) }),
      ),
      0,
      "Ordinary profile retirement violated the fixture's custody or exit proof.",
    );
  },
);
