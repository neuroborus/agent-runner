import { createHash } from "node:crypto";
import { inflateSync } from "node:zlib";

import { decodeLine, decodeUtf8, GitSafetyError } from "./command.js";
import { readWindowsPackedCommit } from "./windows-pack-query.js";

const REF_LIMIT = 8192;
const PACKED_REFS_LIMIT = 8 * 1024 * 1024;
const COMMIT_LIMIT = 4 * 1024 * 1024;
const SHA1 = /^[a-f0-9]{40}$/u;

function invalidHead(cause) {
  return new GitSafetyError(
    "Windows Git HEAD could not be proved from held bytes.",
    {
      cause,
      code: "ERR_UNSUPPORTED_GIT_HEAD",
    },
  );
}

function isObjectId(value) {
  return SHA1.test(value) && value !== "0".repeat(40);
}

function isRef(value) {
  return (
    value.startsWith("refs/") &&
    !/[\x00-\x20\x7f~^:?*\[\\]/u.test(value) &&
    !value.includes("..") &&
    !value.includes("@{") &&
    !value.endsWith(".") &&
    value
      .split("/")
      .every(
        (name) =>
          name &&
          !name.startsWith(".") &&
          !name.toLowerCase().endsWith(".lock"),
      )
  );
}

function parsePackedRefs(bytes, target) {
  if (bytes === null || bytes.length === 0) return null;
  const lines = decodeUtf8(bytes, "Git packed refs").split("\n");
  if (lines.pop() !== "") throw invalidHead();
  const header =
    /^# pack-refs with: ((?:peeled |fully-peeled |sorted )*)$/u.exec(lines[0]);
  const sorted = header?.[1].split(" ").includes("sorted");
  if (header) lines.shift();
  const names = new Set();
  let previous;
  let selected = null;
  let peelable = false;
  for (const line of lines) {
    if (peelable && line.startsWith("^") && isObjectId(line.slice(1))) {
      peelable = false;
      continue;
    }
    const head = line.slice(0, 40);
    const ref = line.slice(41);
    const name = ref.toLowerCase();
    if (line[40] !== " " || !isObjectId(head) || !isRef(ref) || names.has(name))
      throw invalidHead();
    if (sorted) {
      const current = Buffer.from(ref);
      if (previous && Buffer.compare(previous, current) >= 0)
        throw invalidHead();
      previous = current;
    }
    names.add(name);
    peelable = true;
    if (name === target.toLowerCase()) {
      if (ref !== target) throw invalidHead();
      selected = head;
    }
  }
  return selected;
}

function inflateCommit(compressed, head) {
  let inflated;
  try {
    inflated = inflateSync(compressed, {
      maxOutputLength: COMMIT_LIMIT,
      info: true,
    });
  } catch (cause) {
    throw invalidHead(cause);
  }
  const { buffer: object, engine } = inflated;
  const boundary = object.indexOf(0);
  if (
    engine.bytesWritten !== compressed.length ||
    boundary < 0 ||
    !object
      .subarray(0, boundary)
      .equals(Buffer.from(`commit ${object.length - boundary - 1}`)) ||
    createHash("sha1").update(object).digest("hex") !== head
  )
    throw invalidHead();
  return object.subarray(boundary + 1);
}

function readCommitSubject(payload) {
  const text = decodeUtf8(payload, "Git commit");
  const separator = text.indexOf("\n\n");
  if (separator < 0 || text.includes("\0")) throw invalidHead();
  const headers = text.slice(0, separator).split("\n");
  if (!headers[0].startsWith("tree ") || !isObjectId(headers[0].slice(5)))
    throw invalidHead();
  let index = 1;
  while (headers[index]?.startsWith("parent ")) {
    if (!isObjectId(headers[index].slice(7))) throw invalidHead();
    index++;
  }
  for (const field of ["author", "committer"]) {
    if (!headers[index++]?.startsWith(`${field} `)) throw invalidHead();
  }
  for (const line of headers.slice(index)) {
    if (line.startsWith(" ")) continue;
    const match = /^([a-z0-9-]+) (.*)$/u.exec(line);
    if (
      !match ||
      ["tree", "parent", "author", "committer"].includes(match[1]) ||
      (match[1] === "encoding" && !/^utf-8$/iu.test(match[2]))
    )
      throw invalidHead();
  }
  const subject = [];
  for (const line of text.slice(separator + 2).split("\n")) {
    const part = line.replace(/[\t\r\v\f ]+$/u, "");
    if (part === "") {
      if (subject.length !== 0) break;
    } else subject.push(part);
  }
  return subject.join(" ");
}

export async function inspectWindowsHead(
  bindings,
  routing,
  { binary, packDirectory, readIndex, signal, taskPath, onQueryReceipt },
) {
  const { commonDir, gitDir, objects } = routing;
  const { child, read, route } = bindings;
  const headFile = await child(gitDir, "HEAD", "file");
  if (headFile === null) throw invalidHead();
  const headText = decodeLine(await read(headFile, REF_LIMIT), "Git HEAD");
  const packed = await child(commonDir, "packed-refs", "file");
  const packedBytes = packed && (await read(packed, PACKED_REFS_LIMIT));
  let head = headText;
  if (headText.startsWith("ref: ")) {
    const target = headText.slice(5);
    if (!target.startsWith("refs/heads/") || !isRef(target))
      throw invalidHead();
    const loose = await route(target, commonDir, "file", true);
    const packedHead = parsePackedRefs(packedBytes, target);
    if (loose === null && packedHead === null) {
      await bindings.verify();
      return Object.freeze({ head: null, subject: null });
    }
    head = loose
      ? decodeLine(await read(loose, REF_LIMIT), "Git branch ref")
      : packedHead;
  }
  if (!isObjectId(head)) throw invalidHead();
  const fanout = await child(objects, head.slice(0, 2), "directory");
  const file = fanout && (await child(fanout, head.slice(2), "file"));
  let payload;
  if (file === null) {
    const taskDirectory =
      taskPath === undefined
        ? undefined
        : await route(taskPath, undefined, "directory");
    payload = await readWindowsPackedCommit(bindings, {
      taskDirectory,
      onQueryReceipt,
      binary,
      routing,
      packDirectory,
      index: await readIndex(),
      head,
      limit: COMMIT_LIMIT,
      signal,
    });
  } else {
    payload = inflateCommit(await read(file, COMMIT_LIMIT), head);
    await bindings.verify();
  }
  return Object.freeze({ head, subject: readCommitSubject(payload) });
}
