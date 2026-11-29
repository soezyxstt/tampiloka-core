import type { NativeBridge } from "./types.js";

const memoryStore = new Map<string, string>();

export function createWebBridge(): NativeBridge {
  return {
    platform: "web",
    storage: {
      async get(key) {
        if (typeof globalThis.localStorage !== "undefined") {
          return globalThis.localStorage.getItem(key);
        }
        return memoryStore.get(key) ?? null;
      },
      async set(key, value) {
        if (typeof globalThis.localStorage !== "undefined") {
          globalThis.localStorage.setItem(key, value);
          return;
        }
        memoryStore.set(key, value);
      },
      async remove(key) {
        if (typeof globalThis.localStorage !== "undefined") {
          globalThis.localStorage.removeItem(key);
          return;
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
