import { readFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

function containsPath(parent, child) {
  const tail = relative(parent, child);
  return !isAbsolute(tail) && tail !== ".." && !tail.startsWith(`..${sep}`);
}

export function pathsOverlap(left, right) {
  return containsPath(left, right) || containsPath(right, left);
}

function decodePath(value) {
  if (/\\(?!040|011|012|134)/u.test(value))
    throw new Error("Unrecognized mount path escape.");
  const path = value.replace(/\\(040|011|012|134)/gu, (_, octal) =>
    String.fromCharCode(Number.parseInt(octal, 8)),
  );
  if (!isAbsolute(path) || resolve(path) !== path || path.includes("\0"))
    throw new Error("Invalid mount path.");
  return path;
}

export function readMountInfo() {
  return new TextDecoder("utf-8", { fatal: true }).decode(
    readFileSync("/proc/self/mountinfo"),
  );
}

export function readDescriptorInfo(fd) {
  return readFileSync(`/proc/self/fdinfo/${fd}`, "utf8");
}

// Returns null when fdinfo has no mount field; contradictory fields throw.
function parseMountId(text) {
  const fields = text.split("\n").filter((line) => line.startsWith("mnt_id:"));
  if (fields.length === 0) return null;
  const id = /^mnt_id:[ \t]+([1-9]\d*)$/u.exec(fields[0])?.[1];
  if (fields.length !== 1 || id === undefined)
    throw new Error("Contradictory descriptor mount.");
  return id;
}

// Unreadable or absent descriptor evidence is unavailable rather than proved.
export function descriptorMountId(fd, read = readDescriptorInfo) {
  let text;
  try {
    text = read(fd);
  } catch {
    return null;
  }
  return parseMountId(text);
}

export function readMountId(fd) {
  const id = parseMountId(readDescriptorInfo(fd));
  if (id === null) throw new Error("Unverifiable descriptor mount.");
  return id;
}

// Linux dev_t encodes the low and high bits of each device field separately.
export function mountDevice(device) {
  const major = ((device >> 8n) & 0xfffn) | ((device >> 32n) & 0xfffff000n);
  const minor = (device & 0xffn) | ((device >> 12n) & 0xffffff00n);
  return `${major}:${minor}`;
}

export function storageMounts(source) {
  const mounts = new Map();
  for (const line of source.trimEnd().split("\n")) {
    const fields = line.split(" ");
    const [id, parent, device, root, point] = fields;
    const separator = fields.indexOf("-", 6);
    if (
      !/^[1-9]\d*$/u.test(id) ||
      !/^[1-9]\d*$/u.test(parent) ||
      !/^\d+:\d+$/u.test(device) ||
      mounts.has(id) ||
      separator < 6 ||
      fields.length !== separator + 4 ||
      fields.includes("")
    )
      throw new Error("Unverifiable mount table.");
    mounts.set(id, {
      device,
      fileSystem: fields[separator + 1],
      // Namespace handles use an opaque root such as "net:[123]".
      root:
        fields[separator + 1] === "nsfs" && /^\w+:\[\d+\]$/u.test(root)
          ? null
          : decodePath(root),
      point: decodePath(point),
    });
  }

  function backingViews({ path, mountId, device, tail = [] }) {
    const mount = mounts.get(mountId);
    if (
      mount === undefined ||
      mount.root === null ||
      mount.device !== device ||
      !containsPath(mount.point, path)
    )
      throw new Error("Descriptor does not match the mount table.");

    const location = join(path, ...tail);
    if (
      tail.length > 0 &&
      [...mounts.values()].some(
        ({ point }) =>
          point !== path &&
          containsPath(path, point) &&
          pathsOverlap(point, location),
      )
    )
      throw new Error("Mount evidence conflicts with a missing path.");
    // Include any nested views conservatively, even if a stacked mount
    // currently hides one. An exclusion may encompass another bind view.
    const nested = [...mounts.values()].filter(
      ({ point }) => point !== location && containsPath(location, point),
    );
    if (nested.some(({ root }) => root === null))
      throw new Error("Unverifiable nested mount root.");
    return [
      { device, root: join(mount.root, relative(mount.point, path), ...tail) },
      ...nested,
    ];
  }

  // Classifies a location whose descriptor may lack a matching row. Known
  // views are returned for comparison; contradictions throw.
  function locationViews({ path, mountId, device, tail }, { allocation }) {
    const location = join(path, ...tail);
    const own = mountId === null ? undefined : mounts.get(mountId);
    if (
      own !== undefined &&
      (own.root === null || !containsPath(own.point, path))
    )
      throw new Error("Descriptor contradicts the mount table.");
    // A same-device descriptor row is a known view even when it cannot
    // prove the binding; a mounted location binds only through its own row.
    const known = own?.device === device;
    const mounted = [...mounts.values()].some(
      ({ point }) => point === location,
    );
    const available = known && (!mounted || own.point === location);
    if (
      tail.length > 0 &&
      [...mounts.values()].some(
        ({ point }) =>
          point !== path &&
          containsPath(path, point) &&
          pathsOverlap(point, location),
      )
    )
      throw new Error("Mount evidence conflicts with a missing path.");
    const views = known
      ? [{ device, root: join(own.root, relative(own.point, path), ...tail) }]
      : [];
    // Rows at or beneath the location are known views on any device. They
    // never establish its descriptor binding.
    for (const mount of mounts.values()) {
      if (!containsPath(location, mount.point)) continue;
      if (allocation) throw new Error("Unexpected mount inside storage.");
      if (mount.root === null) throw new Error("Unverifiable mount root.");
      views.push(mount);
    }
    return { available, views };
  }

  return {
    backingViews,
    locationViews,
    isVolatileMount({ path, mountId, device }) {
      const mount = mounts.get(mountId);
      return (
        mount?.fileSystem === "tmpfs" &&
        mount.root !== null &&
        mount.device === device &&
        containsPath(mount.point, path) &&
        (mount.point === path ||
          ![...mounts.values()].some(({ point }) => point === path))
      );
    },
    isVolatileRoot(location) {
      return (
        mounts.get(location.mountId)?.fileSystem === "tmpfs" &&
        locationViews(location, { allocation: true }).available
      );
    },
    assertNoNestedMounts(path) {
      for (const { point } of mounts.values()) {
        if (point !== path && containsPath(path, point))
          throw new Error("Unexpected mount inside storage.");
      }
    },
  };
}

export function storageViewsOverlap(left, right) {
  return left.some((a) =>
    right.some((b) => a.device === b.device && pathsOverlap(a.root, b.root)),
  );
}
