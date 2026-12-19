const timestamp = (value) =>
  typeof value === "string" &&
  /^(?:0|[1-9][0-9]{0,18})$/u.test(value) &&
  BigInt(value) <= 9223372036854775807n;

const fields = ["lastAccessTime", "changeTime"];
const isPair = (pair) =>
  pair !== null &&
  typeof pair === "object" &&
  Object.keys(pair).length === fields.length &&
  fields.every((field) => timestamp(pair[field]));

function refused() {
  return Object.assign(
    new Error("Windows sealed stock timestamp proof failed."),
    { code: "ERR_WINDOWS_FILESYSTEM_ANCHOR", reason: "changed" },
  );
}

// Use only the successful runJob receipt for this query's suspended primary.
export function assertStockTimestampRetirement(receipt) {
  if (
    receipt?.resume !== "resumed" ||
    receipt.activeProcesses !== 0 ||
    receipt.totalProcesses !== 1 ||
    receipt.truncated !== false ||
    receipt.capped !== false ||
    receipt.unverified !== 0 ||
    !Array.isArray(receipt.members) ||
    receipt.members.length !== 1 ||
    receipt.members[0]?.id !== 0 ||
    receipt.members[0].exitedBeforeStop !== true ||
    receipt.members[0].exitCode !== 0
  )
    throw refused();
}

export function verifyStockTimestamps(bindings, observations, retirement) {
  assertStockTimestampRetirement(retirement);
  if (!Array.isArray(observations) || observations.length !== bindings.size)
    throw refused();
  const admitted = new Map();
  for (const observation of observations) {
    const binding = bindings.get(observation?.name);
    if (
      binding === undefined ||
      admitted.has(observation.name) ||
      observation.writerClosed !== true ||
      observation.createdSeen !== true ||
      observation.links !== "1" ||
      ["volume", "fileId", "parentId", "creationTime", "links"].some(
        (field) => binding[field] !== observation[field],
      )
    )
      throw refused();
    const { before, terminal, frozenChangeTime } = observation;
    const { prehash, postEof, final } = terminal ?? {};
    if (
      !isPair(before) ||
      before.changeTime !== frozenChangeTime ||
      !isPair(prehash) ||
      !isPair(postEof) ||
      !isPair(final) ||
      postEof.changeTime !== prehash.changeTime ||
      BigInt(postEof.lastAccessTime) < BigInt(prehash.lastAccessTime) ||
      fields.some((field) => final[field] !== postEof[field])
    )
      throw refused();

    const unchanged = fields.every((field) => prehash[field] === before[field]);
    if (
      !unchanged &&
      !fields.every((field) => BigInt(prehash[field]) > BigInt(before[field]))
    )
      throw refused();
    admitted.set(observation.name, {
      ...observation,
      admission: unchanged ? "unchanged" : "advanced",
    });
  }
  return admitted;
}
