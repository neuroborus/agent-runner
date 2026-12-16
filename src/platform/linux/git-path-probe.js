import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readdir, readlink, realpath } from "node:fs/promises";

const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;

function directoryPath(handle) {
  return `/proc/self/fd/${handle.fd}`;
}

export const gitPathProbe = Object.freeze({
  realpath(path) {
    return realpath(path);
  },
  lstat(...args) {
    return lstat(...args);
  },
  async hasCanonicalName(path) {
    return (await realpath(path)) === path;
  },
  // The caller brackets reads with its own path and metadata checks.
  async openFile(path, { nonblocking = false } = {}) {
    const flags = constants.O_RDONLY | NO_FOLLOW;
    const handle = await open(
      path,
      nonblocking ? flags | constants.O_NONBLOCK : flags,
    );
    return {
      stat: () => handle.stat({ bigint: true }),
      readBytes: () => handle.readFile(),
      async readDigest({ includeContent = false } = {}) {
        const hash = createHash("sha256");
        const chunks = [];
        const stream = handle.createReadStream({ autoClose: false });
        for await (const chunk of stream) {
          hash.update(chunk);
          if (includeContent) chunks.push(chunk);
        }
        return {
          hash: hash.digest("hex"),
          ...(includeContent ? { content: Buffer.concat(chunks) } : {}),
        };
      },
      close: () => handle.close(),
    };
  },
  readLink(path) {
    return readlink(path, { encoding: "buffer" });
  },
  openDirectory(path) {
    return open(
      path,
      constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW,
    );
  },
  directoryPath,
  readDirectory(handle, options) {
    return readdir(directoryPath(handle), options);
  },
  isNullDevice(path, stat) {
    return path === "/dev/null" && stat.isCharacterDevice();
  },
  legacyObjectDenialPath() {
    // fdinfo contains descriptor metadata and has no Git object fanout.
    return "/proc/self/fdinfo";
  },
});
