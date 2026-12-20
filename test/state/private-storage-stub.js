import { constants } from "node:fs";
import { dirname } from "node:path";

// An in-memory private-storage driver. It records every request, binds names
// through handle stats as the Windows driver does, and injects refusals or
// host loss at a matched request.

function stubError(code, message = `Stub storage refused: ${code}.`) {
  return Object.assign(new Error(message), { code });
}

export function createStubFilesystem(root) {
  const files = new Map();
  const log = [];
  const faults = [];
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
    isSymbolicLink: () => false,
  });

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

  function nodeAt(path) {
    const node = files.get(path);
    if (node === undefined) throw stubError("ENOENT");
    return node;
  }

  function session() {
    let lost = false;

    async function request(op, path, apply) {
      const entry = { op, path };
      log.push(entry);
      if (lost) {
        entry.lost = true;
        throw stubError("ERR_STUB_HOST_LOST", "Host lost.");
      }
      const index = faults.findIndex((fault) => fault.match(entry));
      if (index !== -1) {
        const [fault] = faults.splice(index, 1);
        lost = fault.lose;
        throw fault.error;
      }
      return apply();
    }

    function handle(path, node) {
      let offset = 0;
      return {
        stat: () =>
          request("stat", path, () => {
            // The native handle stat verifies the full name chain.
            if (files.get(path) !== node)
              throw stubError("ERR_UNSAFE_STATE_FILE");
            return stats(node);
          }),
        read: (buffer, start, length, position) =>
          request("read", path, () => {
            const bytes = node.bytes.subarray(position, position + length);
            bytes.copy(buffer, start);
            return { bytesRead: bytes.length };
          }),
        writeFile: (content) =>
          request("write", path, () => {
            const bytes = Buffer.from(content);
            node.bytes = Buffer.concat([node.bytes.subarray(0, offset), bytes]);
            offset += bytes.length;
          }),
        sync: () => request("sync", path, () => {}),
        close: () => request("close", path, () => {}),
      };
    }

    return {
      close: () => request("close-driver", root, () => {}),
      identityKey: (value) =>
        [value.dev, value.ino, value.birthtimeNs].map(String).join(":"),
      fileIdentity: (path) =>
        request("identity", path, () => stats(nodeAt(path))),
      open: (path, flags) =>
        request("open", path, () => {
          if (!(flags & constants.O_CREAT)) return handle(path, nodeAt(path));
          if (files.has(path)) throw stubError("EEXIST");
          if (dirname(path) !== root) throw stubError("ENOENT");
          return handle(path, create(path, Buffer.alloc(0)));
        }),
      openPublicationWitness: (path) =>
        request("witness", path, () => handle(path, nodeAt(path))),
      syncDirectory: (path) => request("flush", path, () => {}),
      withPublishedFile: async (path, expected, proof, operation) => {
        await request("verify", path, () => {
          if (nodeAt(path).ino !== expected.ino)
            throw stubError("ERR_UNSAFE_STATE_FILE");
        });
        await operation();
      },
      changeName: (path, destination, expected) =>
        request(destination === undefined ? "remove" : "rename", path, () => {
          const node = nodeAt(path);
          if (node.ino !== expected.ino)
            throw stubError("ERR_UNSAFE_STATE_FILE");
          files.delete(path);
          if (destination !== undefined) files.set(destination, node);
        }),
    };
  }

  return {
    files,
    log,
    session,
    write: (path, text) => create(path, Buffer.from(text)),
    // Refuse the first matched request; with `lose`, every later request of
    // that session, including handle closes, rejects as a lost host.
    fault(match, error, { lose = false } = {}) {
      faults.push({ match, error, lose });
    },
  };
}
