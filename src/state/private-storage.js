import { AsyncLocalStorage } from "node:async_hooks";
import { isAbsolute, relative, sep } from "node:path";

import { createPrivateStateStorage } from "../platform/index.js";

const scope = new AsyncLocalStorage();

// The portable journal streams and file helpers share the operation's held
// root, including across nested helpers. A scope grants no mutation authority.
export function bindPrivateStorage(root, requestedRoot) {
  const open = createPrivateStateStorage(requestedRoot);
  if (open === null) return { wrap: (operation) => operation, enabled: false };

  function wrap(operation) {
    return async (...args) => {
      if (scope.getStore()?.open === open) return operation(...args);
      const context = { open, root };
      try {
        return await scope.run(context, operation, ...args);
      } finally {
        if (context.storage !== undefined) {
          const storage = await context.storage.catch(() => null);
          await storage?.close();
        }
      }
    };
  }

  function iterate(iterable) {
    return {
      async *[Symbol.asyncIterator]() {
        const context = { open, root };
        const iterator = iterable[Symbol.asyncIterator]();
        try {
          for (;;) {
            const item = await scope.run(context, () => iterator.next());
            if (item.done) return;
            yield item.value;
          }
        } finally {
          try {
            await scope.run(context, () => iterator.return());
          } finally {
            if (context.storage !== undefined) {
              const storage = await context.storage.catch(() => null);
              await storage?.close();
            }
          }
        }
      },
    };
  }

  return { wrap, iterate, enabled: true };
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
