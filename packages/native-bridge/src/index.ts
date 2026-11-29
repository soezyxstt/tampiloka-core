import type { NativeBridge, TampilokaPlatform } from "./types.js";
import { createWebBridge } from "./web.js";

interface TauriInternals {
  invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
}

interface CapacitorGlobal {
  isNativePlatform?: () => boolean;
  Plugins?: Record<string, Record<string, (...args: unknown[]) => Promise<unknown>>>;
}

function getGlobal(): {
  __TAURI_INTERNALS__?: TauriInternals;
  Capacitor?: CapacitorGlobal;
} {
  return globalThis as unknown as {
    __TAURI_INTERNALS__?: TauriInternals;
    Capacitor?: CapacitorGlobal;
  };
}

export function detectPlatform(): TampilokaPlatform {
  const g = getGlobal();
  if (g.__TAURI_INTERNALS__) return "tauri";
  if (g.Capacitor?.isNativePlatform?.()) return "capacitor";
  return "web";
}

function createTauriBridge(): NativeBridge {
  const fallback = createWebBridge();
  const invoke = <T = unknown>(cmd: string, args?: Record<string, unknown>) =>
    getGlobal().__TAURI_INTERNALS__!.invoke<T>(cmd, args);

  return {
    platform: "tauri",
    storage: {
      async get(key) {
        try {
          return await invoke<string | null>("tampiloka_secure_get", { key });
        } catch {
          return fallback.storage.get(key);
        }
      },
      async set(key, value) {
        try {
          await invoke("tampiloka_secure_set", { key, value });
        } catch {
          await fallback.storage.set(key, value);
        }
      },
      async remove(key) {
        try {
          await invoke("tampiloka_secure_remove", { key });
        } catch {
          await fallback.storage.remove(key);
        }
      },
    },
    printer: {
      async printReceipt(payload) {
        try {
          await invoke("tampiloka_print_receipt", { payload });
        } catch {
          await fallback.printer.printReceipt(payload);
        }
      },
    },
    notifications: {
      async notify(payload) {
        try {
          await invoke("tampiloka_notify", { payload });
        } catch {
          await fallback.notifications.notify(payload);
        }
      },
    },
    authBrowser: {
      async openAuthUrl(url) {
        await invoke("tampiloka_open_auth_browser", { url });
      },
    },
    scanner: {
      async scanBarcode() {
        try {
          return await invoke<string | null>("tampiloka_scan_barcode");
        } catch {
          return null;
        }
      },
    },
  };
}

function createCapacitorBridge(): NativeBridge {
  const fallback = createWebBridge();
  const plugins = () => getGlobal().Capacitor?.Plugins ?? {};

  return {
    platform: "capacitor",
    storage: {
      async get(key) {
        const plugin = plugins().SecureStoragePlugin;
        if (plugin?.get) {
          const res = (await plugin.get({ key })) as { value?: string };
          return res?.value ?? null;
        }
        return fallback.storage.get(key);
      },
      async set(key, value) {
        const plugin = plugins().SecureStoragePlugin;
        if (plugin?.set) {
          await plugin.set({ key, value });
          return;
        }
        await fallback.storage.set(key, value);
      },
      async remove(key) {
        const plugin = plugins().SecureStoragePlugin;
        if (plugin?.remove) {
          await plugin.remove({ key });
          return;
        }
        await fallback.storage.remove(key);
      },
    },
    printer: {
      async printReceipt(payload) {
        const plugin = plugins().TampilokaPrinter;
        if (plugin?.printReceipt) {
          await plugin.printReceipt(payload);
          return;
        }
        await fallback.printer.printReceipt(payload);
      },
    },
    notifications: {
      async notify(payload) {
        const plugin = plugins().LocalNotifications;
        if (plugin?.schedule) {
          await plugin.schedule({
            notifications: [{ id: Date.now() % 2147483647, ...payload }],
          });
          return;
        }
        await fallback.notifications.notify(payload);
      },
    },
    authBrowser: {
      async openAuthUrl(url) {
        const browser = plugins().Browser;
        if (browser?.open) {
          await browser.open({ url });
          return;
        }
        await fallback.authBrowser.openAuthUrl(url);
      },
    },
    scanner: {
      async scanBarcode() {
        const scanner = plugins().BarcodeScanner;
        if (scanner?.scan) {
          const res = (await scanner.scan()) as { content?: string };
          return res?.content ?? null;
        }
        return null;
      },
    },
  };
}

let activeBridge: NativeBridge | null = null;

export function getNativeBridge(): NativeBridge {
  if (activeBridge) return activeBridge;
  const platform = detectPlatform();
  if (platform === "tauri") activeBridge = createTauriBridge();
  else if (platform === "capacitor") activeBridge = createCapacitorBridge();
  else activeBridge = createWebBridge();
  return activeBridge;
}

export function setNativeBridge(bridge: NativeBridge | null): void {
  activeBridge = bridge;
}

export * from "./types.js";
export { createWebBridge } from "./web.js";
