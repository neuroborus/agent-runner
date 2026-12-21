import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { basename, dirname } from "node:path";

// An in-memory private-storage driver. It records every request, binds names
// through handle stats and refuses a second writable witness as the Windows
// driver does, injects refusals or host loss before or after a matched
// request takes effect, and parks a matched request until it is resumed.

function stubError(code, message = `Stub storage refused: ${code}.`) {
  return Object.assign(new Error(message), { code });
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function createStubFilesystem(root) {
  const files = new Map();
  const directories = new Set([root]);
  const pins = new Set();
  const log = [];
  const faults = [];
  const pauses = [];
  let clock = 1_000n;

  const stats = (node) => ({
    dev: 1n,
    ino: node.ino,
    mode: 0o100600n,
    uid: 0n,
    gid: 0n,
    nlink: 1n,
    size: BigInt(node.bytes.length),
    mtimeNs: node.mtimeNs,
    ctimeNs: node.ctimeNs,
    birthtimeNs: node.birthtimeNs,
    isFile: () => true,
    isDirectory: () => false,
    isSymbolicLink: () => false,
  });

  const identityKey = (value) =>
    [value.dev, value.ino, value.birthtimeNs].map(String).join(":");

  function create(path, bytes) {
    clock += 1n;
    const node = {
      ino: clock,
      birthtimeNs: clock,
      mtimeNs: clock,
      ctimeNs: clock,
      bytes,
    };
    files.set(path, node);
    return node;
  }

  function touch(node) {
    clock += 1n;
    node.mtimeNs = clock;
    node.ctimeNs = clock;
  }

  function nodeAt(path) {
    const node = files.get(path);
    if (node === undefined) throw stubError("ENOENT");
    return node;
  }

  const pinned = (path, writableOnly = false) =>
    [...pins].some(
      (pin) => pin.path === path && (!writableOnly || pin.writable),
    );

  function session() {
    const state = { lost: false, pins: new Set() };

    async function request(op, path, details, apply) {
      const entry = { op, path, ...details };
      log.push(entry);
      const paused = pauses.findIndex((pause) => pause.match(entry, log));
      if (paused !== -1) {
        const [pause] = pauses.splice(paused, 1);
        pause.arrive();
        await pause.released;
      }
      if (state.lost) {
        entry.lost = true;
        throw stubError("ERR_STUB_HOST_LOST", "Host lost.");
      }
      const fail = (when) => {
        const index = faults.findIndex(
          (fault) => fault.when === when && fault.match(entry, log),
        );
        if (index === -1) return;
        const [fault] = faults.splice(index, 1);
        fault.then?.();
        if (fault.lose) {
          // A lost host releases every handle it held.
          state.lost = true;
          for (const pin of state.pins) pins.delete(pin);
        }
        throw fault.error;
      };
      fail("before");
      const result = await apply();
      fail("after");
      return result;
    }

    function handle(path, node, pin) {
      let offset = 0;
      const witness = pin !== undefined;
      return {
        path,
        stat: () =>
          request("stat", path, {}, () => {
            // The native handle stat verifies the full name chain.
            if (files.get(path) !== node)
              throw stubError("ERR_UNSAFE_STATE_FILE");
            return stats(node);
          }),
        read: (buffer, start, length, position) =>
          request("read", path, {}, () => {
            const bytes = node.bytes.subarray(position, position + length);
            bytes.copy(buffer, start);
            return { bytesRead: bytes.length };
          }),
        writeFile: (content) =>
          request("write", path, {}, () => {
            const bytes = Buffer.from(content);
            node.bytes = Buffer.concat([node.bytes.subarray(0, offset), bytes]);
            offset += bytes.length;
            touch(node);
          }),
        sync: () => request("sync", path, { witness }, () => {}),
        close: () =>
          request("close", path, { witness }, () => {
            if (!witness) return;
            pins.delete(pin);
            state.pins.delete(pin);
          }),
      };
    }

    return {
      close: () => request("close-driver", root, {}, () => {}),
      identityKey,
      binding: (path) =>
        request("binding", path, {}, () => {
          if (!directories.has(path)) throw stubError("ENOENT");
          return { root: "stub-root", directory: path };
        }),
      inspectDirectory: (path) =>
        request("inspect", path, {}, () => {
          if (files.has(path)) throw stubError("ERR_UNSAFE_STATE_ROOT");
          if (!directories.has(path)) throw stubError("ENOENT");
        }),
      mkdir: (path, { allowExisting = false } = {}) =>
        request("mkdir", path, {}, () => {
          if (directories.has(path)) {
            if (!allowExisting) throw stubError("EEXIST");
            return;
          }
          if (!directories.has(dirname(path))) throw stubError("ENOENT");
          directories.add(path);
        }),
      readdir: (path) =>
        request("readdir", path, {}, () =>
          [...files.keys(), ...directories]
            .filter((entry) => entry !== path && dirname(entry) === path)
            .map((entry) => basename(entry)),
        ),
      lstat: (path) => request("lstat", path, {}, () => stats(nodeAt(path))),
      fileIdentity: (path) =>
        request("identity", path, {}, () => stats(nodeAt(path))),
      open: (path, flags, { observe = false } = {}) =>
        request(
          "open",
          path,
          {
            observe,
            ...((flags & constants.O_CREAT) !== 0 && { create: true }),
          },
          () => {
            if (flags & constants.O_CREAT) {
              if (files.has(path)) throw stubError("EEXIST");
              if (!directories.has(dirname(path))) throw stubError("ENOENT");
              return handle(path, create(path, Buffer.alloc(0)));
            }
            const node = nodeAt(path);
            if (
              flags & (constants.O_WRONLY | constants.O_RDWR) &&
              pinned(path, true)
            )
              throw stubError("EBUSY");
            return handle(path, node);
          },
        ),
      openPublicationWitness: (path, { writable = false } = {}) =>
        request("witness", path, { writable }, () => {
          const node = nodeAt(path);
          // A writable witness shares only reads.
          if (writable && pinned(path, true)) throw stubError("EBUSY");
          const pin = { path, writable };
          pins.add(pin);
          state.pins.add(pin);
          return handle(path, node, pin);
        }),
      syncDirectory: (path) => request("flush", path, {}, () => {}),
      syncAncestry: (path) => request("flush-ancestry", path, {}, () => {}),
      withPublishedFile: async (path, expected, proof, operation) => {
        await request("verify", path, {}, () => {
          const node = nodeAt(path);
          if (
            identityKey(stats(node)) !== identityKey(expected) ||
            node.bytes.length !== proof.size ||
            sha256(node.bytes) !== proof.digest
          )
            throw stubError("ERR_UNSAFE_STATE_FILE");
        });
        await operation();
      },
      changeName: (path, destination, expected, options = {}) => {
        const { previous, witnesses, expectedText, expectedProof } = options;
        const op =
          destination === undefined
            ? "remove"
            : previous === undefined &&
                witnesses === undefined &&
                !options.atomicIdentity
              ? "rename"
              : "replace";
        return request(
          op,
          path,
          {
            destination,
            witnesses: witnesses?.map(({ path }) => path),
            guarded: previous !== undefined,
          },
          () => {
            const node = nodeAt(path);
            if (
              identityKey(stats(node)) !== identityKey(expected) ||
              (expectedText !== undefined &&
                sha256(node.bytes) !== sha256(expectedText)) ||
              witnesses?.some(
                (witness) =>
                  dirname(witness.path) !== dirname(path) ||
                  !pinned(witness.path),
              )
            )
              throw stubError("ERR_UNSAFE_STATE_FILE");
            if (pinned(path)) throw stubError("EBUSY");
            if (destination === undefined) {
              files.delete(path);
              return;
            }
            const prior = files.get(destination);
            if (prior === undefined) {
              if (previous !== undefined)
                throw stubError("ERR_UNSAFE_STATE_FILE");
            } else if (previous === undefined && op === "replace") {
              if (!options.atomicIdentity) throw stubError("EEXIST");
            } else if (previous === undefined) {
              throw stubError("EEXIST");
            } else if (
              identityKey(stats(prior)) !== identityKey(previous) ||
              (expectedProof !== undefined &&
                (prior.bytes.length !== expectedProof.size ||
                  sha256(prior.bytes) !== expectedProof.digest))
            ) {
              throw stubError("ERR_UNSAFE_STATE_FILE");
            }
            if (prior !== undefined && pinned(destination))
              throw stubError("EBUSY");
            files.delete(path);
            files.set(destination, node);
          },
        );
      },
    };
  }

  return {
    files,
    directories,
    log,
    session,
    write: (path, text) => create(path, Buffer.from(text)),
    // Refuse the first matched request before it applies, or after it with
    // `when: "after"`. With `lose`, every later request of that session,
    // including handle closes, rejects as a lost host.
    fault(match, error, { lose = false, when = "before", then } = {}) {
      faults.push({ match, error, lose, when, then });
    },
    // Park the first matched request before it applies. `reached` resolves
    // once it is parked; `resume` lets it continue and may be repeated.
    pause(match) {
      let arrive;
      let resume;
      const reached = new Promise((resolve) => (arrive = resolve));
      const released = new Promise((resolve) => (resume = resolve));
      pauses.push({ match, arrive, released });
      return { reached, resume };
    },
    text: (path) => files.get(path)?.bytes.toString("utf8"),
    identity: (path) => {
      const node = files.get(path);
      return node === undefined ? undefined : identityKey(stats(node));
    },
    move(from, to) {
      files.set(to, nodeAt(from));
      files.delete(from);
    },
    names: (directory) =>
      [...files.keys()]
        .filter((path) => dirname(path) === directory)
        .map((path) => basename(path))
        .sort(),
  };
}
