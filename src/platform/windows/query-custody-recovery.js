import { createHash } from "node:crypto";

import {
  parseFrame,
  parseWindowsBootId,
  windowsProcessIdentity,
} from "./process-facts/index.js";

const header = "Agent Runner sealed query custody 1\n";
const roles = ["host", "control", "primary"];
const proofKinds = ["absent", "replaced", "exited"];
const digest = (text) => createHash("sha256").update(text).digest("hex");
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

const recoveryIdentity = ["account", "name", "sid", "prefixSha256"];

function exactFields(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

export function validRecoveryRequest(request) {
  return (
    exactFields(request, [...recoveryIdentity, "registryContinuityVerified"]) &&
    request.registryContinuityVerified === true &&
    typeof request.account === "string" &&
    /^S-1-(?:[0-9]{1,10}-){1,15}[0-9]{1,10}$/u.test(request.account) &&
    typeof request.name === "string" &&
    /^runnerquery[0-9a-f]{32}$/u.test(request.name) &&
    typeof request.sid === "string" &&
    /^S-1-15-2(?:-[0-9]{1,10}){7}$/u.test(request.sid) &&
    typeof request.prefixSha256 === "string" &&
    /^[0-9a-f]{64}$/u.test(request.prefixSha256)
  );
}

function ticks(value) {
  return (
    typeof value === "string" &&
    /^[1-9][0-9]{0,19}$/u.test(value) &&
    BigInt(value) <= 0xffff_ffff_ffff_ffffn
  );
}

function isGeneration(value, extra = []) {
  return (
    exactFields(value, ["pid", "bootId", "startTicks", ...extra]) &&
    Number.isInteger(value.pid) &&
    value.pid > 0 &&
    value.pid <= 0xffff_ffff &&
    parseWindowsBootId(value.bootId) !== null &&
    ticks(value.startTicks)
  );
}

function validLaunch(steps, sid) {
  const [authorized, controlAuthorized, released] = steps;
  if (!steps.every((step) => exactFields(step, roles))) return false;
  const { host, control, primary } = released;
  return (
    authorized.control === null &&
    authorized.primary === null &&
    controlAuthorized.primary === null &&
    same(authorized.host, host) &&
    same(controlAuthorized.host, host) &&
    same(controlAuthorized.control, control) &&
    isGeneration(host) &&
    isGeneration(control) &&
    isGeneration(primary, ["jobMembership", "policy"]) &&
    new Set(roles.map((role) => released[role].pid)).size === roles.length &&
    roles.every((role) => released[role].bootId === host.bootId) &&
    BigInt(host.startTicks) <= BigInt(primary.startTicks) &&
    BigInt(primary.startTicks) <= BigInt(control.startTicks) &&
    // The reviewed v1 producer records this only after the never-resumed
    // control Job retires. The primary Job is anonymous, non-inheritable,
    // active-one, non-breakaway and kill-on-close.
    primary.jobMembership === "sole-suspended-primary" &&
    exactFields(primary.policy, [
      "mode",
      "packageSid",
      "capability",
      "optOutProof",
    ]) &&
    primary.policy.mode === "lpac" &&
    primary.policy.packageSid === sid &&
    primary.policy.capability === "registryRead" &&
    ["token-information", "synthetic-access"].includes(
      primary.policy.optOutProof,
    )
  );
}

function checkpointFor(request, intentRow, version) {
  const { account, name, sid, prefixSha256 } = request;
  return {
    type: "recovery-complete",
    version,
    account,
    name,
    sid,
    prefixSha256,
    intentSha256: digest(intentRow),
  };
}

function readJournal(request, facts) {
  const { text } = facts;
  if (
    typeof text !== "string" ||
    !text.startsWith(header) ||
    !text.endsWith("\n") ||
    text.includes("\r") ||
    facts.account !== request.account
  )
    return;
  const lines = text.slice(header.length, -1).split("\n");
  const first = parseFrame(lines[0]);
  const version = first?.version;
  if (version !== 1 && version !== 2) return;
  const launchOffset = version === 2 ? 3 : 2;
  const prefixLength = launchOffset + 3;
  if (
    lines.length < prefixLength ||
    lines.length > prefixLength + 2 ||
    lines.some(
      (line) =>
        !line.startsWith("{") ||
        !line.endsWith("}") ||
        Buffer.byteLength(line) >= 32_768,
    ) ||
    digest(header + lines.slice(0, prefixLength).join("\n") + "\n") !==
      request.prefixSha256
  )
    return;
  const rows = lines.map(parseFrame);
  const released = rows[prefixLength - 1];
  const filesystem = released?.filesystem;
  const processRoles = version === 2 ? [...roles, "filesystem"] : roles;
  if (
    (version === 2 && !isGeneration(filesystem)) ||
    !rows
      .slice(0, prefixLength)
      .every(
        (row, index) =>
          exactFields(row, [
            "version",
            "name",
            "sid",
            "account",
            "local",
            "localBinding",
            "priorAbsent",
            "phase",
            "evidence",
            "launch",
            ...(version === 2 ? ["filesystem"] : []),
          ]) &&
          row.version === version &&
          row.phase === (index === 0 ? "registering" : "registered") &&
          row.priorAbsent === true &&
          row.name === request.name &&
          row.sid === request.sid &&
          row.account === request.account &&
          row.local === facts.local &&
          same(row.localBinding, facts.localBinding) &&
          (index === 0
            ? row.evidence === null
            : same(row.evidence, released.evidence)) &&
          (version === 1 ||
            same(row.filesystem, index < 2 ? null : filesystem)) &&
          (index >= launchOffset || row.launch === null),
      ) ||
    !validLaunch(
      rows.slice(launchOffset, prefixLength).map(({ launch }) => launch),
      request.sid,
    ) ||
    (version === 2 &&
      (filesystem.bootId !== released.launch.host.bootId ||
        roles.some((role) => released.launch[role].pid === filesystem.pid) ||
        BigInt(filesystem.startTicks) >
          BigInt(released.launch.host.startTicks)))
  )
    return;

  const generations =
    version === 2 ? { ...released.launch, filesystem } : released.launch;
  const entry = { version, generations, processRoles };
  const intent = rows[prefixLength];
  if (intent === undefined) return entry;
  if (
    !exactFields(intent, ["type", "version", "prefixSha256", "processes"]) ||
    intent.type !== "recovery-delete-intent" ||
    intent.version !== version ||
    intent.prefixSha256 !== request.prefixSha256 ||
    !exactFields(intent.processes, processRoles) ||
    !processRoles.every((role) => proofKinds.includes(intent.processes[role]))
  )
    return;
  const intentRow = lines[prefixLength] + "\n";
  const completion = lines[prefixLength + 1];
  const completionRow =
    completion === undefined ? undefined : completion + "\n";
  if (
    completionRow !== undefined &&
    !same(rows[prefixLength + 1], checkpointFor(request, intentRow, version))
  )
    return;
  return { ...entry, intentRow, completionRow };
}

function processProof(generation, observation) {
  if (exactFields(observation, ["openError"]))
    return observation.openError === 87 ? "absent" : undefined;
  if (!ticks(observation?.creationTime)) return;
  if (observation.creationTime !== generation.startTicks)
    return exactFields(observation, ["creationTime"]) ? "replaced" : undefined;
  if (
    exactFields(observation, ["creationTime", "wait"]) &&
    observation.wait === 0
  )
    return "exited";
}

// The native host owns the protected journal and held handles throughout this
// exchange. This adapter validates evidence and controls advancement. Native
// durability acknowledgements gate deletion and completion publication.
export async function settleReleasedQueryRecovery(
  request,
  facts,
  exchange,
  acknowledge,
  unavailable,
) {
  if (facts.sid !== request.sid) throw unavailable({ stage: "derive" });
  let entry;
  try {
    entry = readJournal(request, facts);
  } catch {
    // Invalid journal JSON is a bounded refusal with no raw journal data.
  }
  if (entry === undefined) throw unavailable({ stage: "profile-journal" });

  let bootId;
  try {
    bootId = windowsProcessIdentity({
      ...facts.boot,
      creationTime: "1",
    }).bootId;
  } catch {
    // An unsupported or unproved boot supplies no recovery authority.
  }
  const { generations, processRoles, version } = entry;
  if (bootId !== generations.host.bootId)
    throw unavailable({ stage: "profile-retirement" });

  const inspection = await exchange(
    { type: "inspect-recovery" },
    "recovery-inspected",
  );
  if (!exactFields(inspection, ["type", "absent", "processes"]))
    throw unavailable({ stage: "profile-retirement" });
  const { absent, processes } = inspection;
  let { intentRow } = entry;
  if (absent === false && entry.completionRow === undefined) {
    if (!exactFields(processes, processRoles))
      throw unavailable({ stage: "profile-retirement" });
    const proofs = Object.fromEntries(
      processRoles.map((role) => [
        role,
        processProof(generations[role], processes[role]),
      ]),
    );
    if (!processRoles.every((role) => proofKinds.includes(proofs[role])))
      throw unavailable({ stage: "profile-retirement" });
    intentRow ??=
      JSON.stringify({
        type: "recovery-delete-intent",
        version,
        prefixSha256: request.prefixSha256,
        processes: proofs,
      }) + "\n";
  } else if (
    absent !== true ||
    intentRow === undefined ||
    (version === 1
      ? processes !== null
      : !exactFields(processes, ["filesystem"]) ||
        !processProof(generations.filesystem, processes.filesystem))
  ) {
    throw unavailable({ stage: "profile-retirement" });
  }

  if (entry.completionRow === undefined) {
    await exchange(
      { type: "persist-recovery-intent", row: intentRow },
      "recovery-intent-durable",
    );
    if (!absent)
      await exchange({ type: "delete-released-profile" }, "recovery-deleted");
  }

  const checkpoint = checkpointFor(request, intentRow, version);
  await exchange(
    {
      type: "persist-recovery-completion",
      row: entry.completionRow ?? JSON.stringify(checkpoint) + "\n",
    },
    "recovery-completion-durable",
  );
  const published = Object.freeze(
    await exchange({ type: "publish-recovery" }, "recovery-complete"),
  );
  const expected = { ...checkpoint, intentRow };
  if (
    !exactFields(published, Object.keys(expected)) ||
    !Object.keys(expected).every(
      (field) => published[field] === expected[field],
    )
  )
    throw unavailable({ stage: "recovery-complete" });

  const ack = {
    type: "acknowledge-recovery",
    prefixSha256: checkpoint.prefixSha256,
    intentSha256: checkpoint.intentSha256,
  };
  const received = await acknowledge(published);
  if (
    !exactFields(received, Object.keys(ack)) ||
    !Object.keys(ack).every((field) => received[field] === ack[field])
  )
    throw unavailable({ stage: "recovery-acknowledged" });
  await exchange(ack, "recovery-acknowledged");
  return published;
}
