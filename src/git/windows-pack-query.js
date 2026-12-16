import { createHash } from "node:crypto";

import { runSealedWindowsQuery } from "../platform/index.js";
import { GitSafetyError } from "./command.js";
import { unsupportedWindowsRepository } from "./windows-bindings.js";

const PACK_LIMIT = 64 * 1024 * 1024;
const PACK_INDEX_LIMIT = 8 * 1024 * 1024;
const MAX_PACKS = 128;
const PACK_INDEX_NAME = /^pack-([a-f0-9]{40})\.idx$/u;
const SHA1_BYTES = 20;

const sha1 = (bytes) => createHash("sha1").update(bytes).digest();

function invalidStorage() {
  return unsupportedWindowsRepository(
    "Windows Git object or index storage is unsupported or ambiguous.",
  );
}

function checkedBody(bytes) {
  if (
    bytes.length < 12 + SHA1_BYTES ||
    !sha1(bytes.subarray(0, -SHA1_BYTES)).equals(bytes.subarray(-SHA1_BYTES))
  )
    throw invalidStorage();
  return bytes.subarray(0, -SHA1_BYTES);
}

// Locate the extension table from the literal DIRC entries. A byte search
// for "link" would mistake an ordinary filename or entry payload for a route.
export function assertStandaloneWindowsIndex(bytes) {
  if (bytes === null) return;
  const body = checkedBody(bytes);
  const version = body.readUInt32BE(4);
  if (body.toString("latin1", 0, 4) !== "DIRC" || ![2, 3, 4].includes(version))
    throw invalidStorage();
  const entries = body.readUInt32BE(8);
  let offset = 12;
  let previousPathLength = 0;
  let hasEmptyPath = false;
  for (let index = 0; index < entries; index++) {
    const start = offset;
    if (offset + 62 >= body.length) throw invalidStorage();
    const flags = body.readUInt16BE(offset + 60);
    offset += 62;
    if ((flags & 0x4000) !== 0) {
      if (version === 2 || offset + 2 >= body.length) throw invalidStorage();
      offset += 2;
    }
    let prefix = 0;
    if (version === 4) {
      // Git uses the same incrementing base-128 encoding as OFS_DELTA.
      let cut = 0;
      do {
        if (offset >= body.length || cut > previousPathLength)
          throw invalidStorage();
        const byte = body[offset++];
        cut = cut * 128 + (byte & 0x7f);
        if (byte < 128) break;
        cut++;
      } while (true);
      if (cut > previousPathLength) throw invalidStorage();
      prefix = previousPathLength - cut;
    }
    const nul = body.indexOf(0, offset);
    if (nul < 0) throw invalidStorage();
    previousPathLength = prefix + nul - offset;
    if (previousPathLength === 0) hasEmptyPath = true;
    if (Math.min(previousPathLength, 0xfff) !== (flags & 0xfff))
      throw invalidStorage();
    offset = nul + 1;
    if (version !== 4) {
      const padding = (8 - ((offset - start) % 8)) % 8;
      if (
        offset + padding > body.length ||
        body.subarray(offset, offset + padding).some((byte) => byte !== 0)
      )
        throw invalidStorage();
      offset += padding;
    }
  }
  while (offset < body.length) {
    if (offset + 8 > body.length) throw invalidStorage();
    const signature = body.toString("latin1", offset, offset + 4);
    if (signature === "link")
      throw unsupportedWindowsRepository(
        "Windows Git index uses split storage.",
      );
    // Unknown mandatory extensions, including sparse-directory sdir.
    if (!/^[A-Z][A-Za-z0-9]{3}$/u.test(signature)) throw invalidStorage();
    offset += 8 + body.readUInt32BE(offset + 4);
    if (offset > body.length) throw invalidStorage();
  }
  if (hasEmptyPath) throw invalidStorage();
}

function packIndexContains(bytes, packId, head) {
  const index = checkedBody(bytes);
  const names = 8 + 256 * 4;
  if (
    index.length < names + SHA1_BYTES ||
    index.readUInt32BE(0) !== 0xff744f63 ||
    index.readUInt32BE(4) !== 2 ||
    index.subarray(-SHA1_BYTES).toString("hex") !== packId
  )
    throw invalidStorage();
  const count = index.readUInt32BE(names - 4);
  const largeOffsets = index.length - SHA1_BYTES - names - count * 28;
  if (largeOffsets < 0 || largeOffsets % 8 !== 0 || largeOffsets / 8 > count)
    throw invalidStorage();
  const object = Buffer.from(head, "hex");
  let low = 0;
  let high = count;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    const start = names + mid * SHA1_BYTES;
    const order = Buffer.compare(
      index.subarray(start, start + SHA1_BYTES),
      object,
    );
    if (order === 0) return true;
    if (order < 0) low = mid + 1;
    else high = mid;
  }
  return false;
}

async function selectPack(bindings, directory, head) {
  if (directory === null) throw invalidStorage();
  const entries = (await bindings.list(directory))
    .filter(({ name }) => PACK_INDEX_NAME.test(name.toLowerCase()))
    .sort((left, right) => (left.name < right.name ? -1 : 1));
  if (entries.length > MAX_PACKS) throw invalidStorage();
  let scanned = 0;
  for (const { name } of entries) {
    const match = PACK_INDEX_NAME.exec(name);
    if (match === null) throw invalidStorage();
    const [, id] = match;
    const idx = await bindings.child(directory, name, "file");
    if (idx === null) throw invalidStorage();
    const indexBytes = await bindings.read(idx, PACK_INDEX_LIMIT);
    scanned += indexBytes.length;
    if (scanned > PACK_LIMIT) throw invalidStorage();
    if (!packIndexContains(indexBytes, id, head)) continue;
    const packName = `pack-${id}.pack`;
    const pack = await bindings.child(directory, packName, "file");
    if (pack === null) throw invalidStorage();
    const bytes = await bindings.read(pack, PACK_LIMIT);
    const body = checkedBody(bytes);
    if (
      body.toString("latin1", 0, 4) !== "PACK" ||
      ![2, 3].includes(body.readUInt32BE(4)) ||
      bytes.subarray(-SHA1_BYTES).toString("hex") !== id
    )
      throw invalidStorage();
    return [
      { path: `git/objects/pack/${name}`, bytes: indexBytes },
      { path: `git/objects/pack/${packName}`, bytes },
    ];
  }
  throw invalidStorage();
}

export async function readWindowsPackedCommit(
  bindings,
  {
    binary,
    routing: { root, gitDir, commonDir },
    packDirectory,
    index,
    head,
    limit,
    signal,
  },
) {
  assertStandaloneWindowsIndex(index);
  const files = await selectPack(bindings, packDirectory, head);
  files.push(
    { path: "git/HEAD", bytes: Buffer.from(`${head}\n`) },
    { path: "git/config", bytes: Buffer.alloc(0) },
    { path: "global", bytes: Buffer.alloc(0) },
  );
  // This object-only query needs no index or live ref files. Its synthetic
  // HEAD comes from the held resolution, and no live configuration is copied.
  let result;
  try {
    result = await runSealedWindowsQuery({
      binary,
      excluded: [root, gitDir, commonDir].map(({ path, identity }) => ({
        path,
        identity,
      })),
      files,
      directories: ["worktree", "git/refs"],
      signal,
      verifyInputs: bindings.verify,
      command(path) {
        return {
          args: ["--no-pager", "--no-replace-objects", "cat-file", "--batch"],
          input: `${head}\n`,
          maxOutput: limit + 128,
          env: {
            HOME: path(""),
            USERPROFILE: path(""),
            XDG_CONFIG_HOME: path(""),
            GIT_DIR: path("git"),
            GIT_COMMON_DIR: path("git"),
            GIT_WORK_TREE: path("worktree"),
            GIT_OBJECT_DIRECTORY: path("git/objects"),
            GIT_CONFIG_GLOBAL: path("global"),
            GIT_CONFIG_NOSYSTEM: "1",
            GIT_ATTR_NOSYSTEM: "1",
            GIT_TERMINAL_PROMPT: "0",
            GIT_OPTIONAL_LOCKS: "0",
            GIT_NO_REPLACE_OBJECTS: "1",
            GIT_NO_LAZY_FETCH: "1",
            GIT_ALLOW_PROTOCOL: "",
          },
        };
      },
    });
  } catch (cause) {
    signal?.throwIfAborted();
    if (
      cause instanceof GitSafetyError ||
      cause?.code === "ERR_WINDOWS_FILESYSTEM_ANCHOR"
    )
      throw cause;
    throw new GitSafetyError("Windows sealed Git query is unavailable.", {
      code: "ERR_GIT_UNAVAILABLE",
      cause,
    });
  }
  const { stdout, stderr, exitCode } = result;
  const newline = stdout.indexOf(0x0a);
  const header =
    newline > 0 && newline <= 80
      ? /^([a-f0-9]{40}) commit ([1-9][0-9]{0,7})$/u.exec(
          stdout.toString("latin1", 0, newline),
        )
      : null;
  const length = header === null ? 0 : Number(header[2]);
  if (
    exitCode !== 0 ||
    stderr.length !== 0 ||
    header === null ||
    header[1] !== head ||
    length > limit ||
    stdout.length !== newline + 1 + length + 1 ||
    stdout.at(-1) !== 0x0a
  )
    throw new GitSafetyError(
      "Windows Git did not decode the selected commit.",
      {
        code: "ERR_UNSUPPORTED_GIT_HEAD",
      },
    );
  const payload = stdout.subarray(newline + 1, -1);
  if (
    createHash("sha1")
      .update(`commit ${length}\0`)
      .update(payload)
      .digest("hex") !== head
  )
    throw new GitSafetyError("Windows Git decoded an unexpected commit.", {
      code: "ERR_UNSUPPORTED_GIT_HEAD",
    });
  return payload;
}
