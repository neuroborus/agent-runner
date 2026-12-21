import { AsyncLocalStorage } from "node:async_hooks";
import { isAbsolute, relative, sep } from "node:path";

import { createPrivateStateStorage } from "../platform/index.js";

const scope = new AsyncLocalStorage();

// Run an operation, then always await its cleanup. On private storage the
// host may already be lost, so a cleanup rejection never replaces the
// operation's own failure. POSIX callers (`storage === null`) keep the
// ordinary precedence, where a cleanup rejection propagates.
export async function withStorageCleanup(storage, operation, cleanup) {
  let result;
  try {
    result = await operation();
  } catch (cause) {
    try {
      await cleanup();
    } catch (cleanupCause) {
      if (storage === null) throw cleanupCause;
    }
    throw cause;
  }
  await cleanup();
  return result;
}

async function closeScope(context) {
  if (context.storage === undefined) return;
  const storage = await context.storage.catch(() => null);
  await storage?.close();
}

// The portable journal streams and file helpers share the operation's held
// root, including across nested helpers. A scope grants no mutation authority.
// The location carries the requested root `path` and the existing `base`
// beneath which the platform prepares it.
export function bindPrivateStorage(
  root,
  location,
  open = createPrivateStateStorage(location),
) {
  if (open === null) {
    const unchanged = (operation) => operation;
    return { wrap: unchanged, rebind: unchanged, enabled: false };
  }

  function rebind(operation) {
    return async (...args) => {
      const context = { open, root };
      // Every bound scope is private, so its closer keeps the first failure.
      return withStorageCleanup(
        open,
        () => scope.run(context, operation, ...args),
        () => closeScope(context),
      );
    };
  }

  function wrap(operation) {
    const rebound = rebind(operation);
    return async (...args) =>
      scope.getStore()?.open === open ? operation(...args) : rebound(...args);
  }

  function iterate(iterable) {
    return {
      async *[Symbol.asyncIterator]() {
        const context = { open, root };
        const iterator = iterable[Symbol.asyncIterator]();
        let failure = null;
        try {
          for (;;) {
            const item = await scope.run(context, () => iterator.next());
            if (item.done) return;
            yield item.value;
          }
        } catch (cause) {
          failure = { cause };
          throw cause;
        } finally {
          const rethrow = async () => {
            if (failure !== null) throw failure.cause;
          };
          await withStorageCleanup(
            open,
            () =>
              withStorageCleanup(open, rethrow, () =>
                scope.run(context, () => iterator.return()),
              ),
            () => closeScope(context),
          );
        }
      },
    };
  }

  return { wrap, rebind, iterate, enabled: true };
}

export function privateStorageFor(path, { create = false } = {}) {
  const context = scope.getStore();
  if (context === undefined) return null;
  const fromRoot = relative(context.root, path);
  if (isAbsolute(fromRoot) || fromRoot.split(sep).includes("..")) return null;
  if (context.storage === undefined) {
    context.storage = context.open(create);
    // Internal policy also uses this accessor to detect the scoped driver.
    void context.storage.catch(() => {});
  }
  return context.storage;
}
