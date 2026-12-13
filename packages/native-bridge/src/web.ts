import type { NativeBridge } from "./types.js";

export function createWebBridge(): NativeBridge {
  const memoryStore = new Map<string, string>();

  return {
    platform: "web",
    storage: {
      async get(key) {
        if (memoryStore.has(key)) {
          return memoryStore.get(key) ?? null;
        }
        try {
          if (typeof globalThis.localStorage !== "undefined") {
            return globalThis.localStorage.getItem(key);
          }
        } catch {
          // Fall back to per-instance memory store when localStorage is blocked.
        }
        return null;
      },
      async set(key, value) {
        try {
          if (typeof globalThis.localStorage !== "undefined") {
            globalThis.localStorage.setItem(key, value);
            memoryStore.delete(key);
            return;
          }
        } catch {
          // Fall back to per-instance memory store on SecurityError / QuotaExceededError.
        }
        memoryStore.set(key, value);
      },
      async remove(key) {
        try {
          if (typeof globalThis.localStorage !== "undefined") {
            globalThis.localStorage.removeItem(key);
          }
        } catch {
          // Ignore storage access errors and ensure memory fallback is cleared.
        }
        memoryStore.delete(key);
      },
    },
    printer: {
      async printReceipt() {
        if (typeof globalThis.window?.print === "function") {
          globalThis.window.print();
        }
      },
    },
    notifications: {
      async notify(payload) {
        if (
          typeof globalThis.Notification !== "undefined" &&
          globalThis.Notification.permission === "granted"
        ) {
          new globalThis.Notification(payload.title, {
            body: payload.body,
            tag: payload.tag,
          });
        }
      },
    },
    authBrowser: {
      async openAuthUrl(url) {
        if (typeof globalThis.window !== "undefined") {
          globalThis.window.location.assign(url);
        }
      },
    },
    scanner: {
      async scanBarcode() {
        return null;
      },
    },
  };
}
