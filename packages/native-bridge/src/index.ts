import {
  NativeBridgeError,
  type NativeBridge,
  type TampilokaPlatform,
} from "./types.js";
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
        return invoke<string | null>("tampiloka_secure_get", { key });
      },
      async set(key, value) {
        await invoke("tampiloka_secure_set", { key, value });
      },
      async remove(key) {
        await invoke("tampiloka_secure_remove", { key });
      },
    },
    printer: {
      async printReceipt(payload, options) {
        try {
          await invoke("tampiloka_print_receipt", { payload });
        } catch (err) {
          if (options?.allowWebFallback) {
            await fallback.printer.printReceipt(payload);
            return;
          }
          throw new NativeBridgeError(
            "PRINTER_FAILED",
            "Native receipt printing failed",
            err,
          );
        }
      },
    },
    notifications: {
      async notify(payload, options) {
        try {
          await invoke("tampiloka_notify", { payload });
        } catch (err) {
          if (options?.allowWebFallback) {
            await fallback.notifications.notify(payload);
            return;
          }
          throw new NativeBridgeError(
            "NOTIFICATION_FAILED",
            "Native notification failed",
            err,
          );
        }
      },
    },
    authBrowser: {
      async openAuthUrl(url) {
        await invoke("tampiloka_open_auth_browser", { url });
      },
    },
    scanner: {
      async scanBarcode(options) {
        try {
          return await invoke<string | null>("tampiloka_scan_barcode");
        } catch (err) {
          if (options?.allowWebFallback) {
            return fallback.scanner.scanBarcode();
          }
          throw new NativeBridgeError(
            "SCANNER_FAILED",
            "Native barcode scan failed",
            err,
          );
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
        throw new NativeBridgeError("SECURE_STORAGE_UNAVAILABLE");
      },
      async set(key, value) {
        const plugin = plugins().SecureStoragePlugin;
        if (plugin?.set) {
          await plugin.set({ key, value });
          return;
        }
        throw new NativeBridgeError("SECURE_STORAGE_UNAVAILABLE");
      },
      async remove(key) {
        const plugin = plugins().SecureStoragePlugin;
        if (plugin?.remove) {
          await plugin.remove({ key });
          return;
        }
        throw new NativeBridgeError("SECURE_STORAGE_UNAVAILABLE");
      },
    },
    printer: {
      async printReceipt(payload, options) {
        const plugin = plugins().TampilokaPrinter;
        if (plugin?.printReceipt) {
          try {
            await plugin.printReceipt(payload);
            return;
          } catch (err) {
            if (options?.allowWebFallback) {
              await fallback.printer.printReceipt(payload);
              return;
            }
            throw new NativeBridgeError(
              "PRINTER_FAILED",
              "Native receipt printing failed",
              err,
            );
          }
        }
        if (options?.allowWebFallback) {
          await fallback.printer.printReceipt(payload);
          return;
        }
        throw new NativeBridgeError(
          "BRIDGE_UNAVAILABLE",
          "Capacitor TampilokaPrinter plugin unavailable",
        );
      },
    },
    notifications: {
      async notify(payload, options) {
        const plugin = plugins().LocalNotifications;
        if (plugin?.schedule) {
          try {
            await plugin.schedule({
              notifications: [{ id: Date.now() % 2147483647, ...payload }],
            });
            return;
          } catch (err) {
            if (options?.allowWebFallback) {
              await fallback.notifications.notify(payload);
              return;
            }
            throw new NativeBridgeError(
              "NOTIFICATION_FAILED",
              "Native notification failed",
              err,
            );
          }
        }
        if (options?.allowWebFallback) {
          await fallback.notifications.notify(payload);
          return;
        }
        throw new NativeBridgeError(
          "BRIDGE_UNAVAILABLE",
          "Capacitor LocalNotifications plugin unavailable",
        );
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
      async scanBarcode(options) {
        const scanner = plugins().BarcodeScanner;
        if (scanner?.scan) {
          try {
            const res = (await scanner.scan()) as { content?: string };
            return res?.content ?? null;
          } catch (err) {
            if (options?.allowWebFallback) {
              return fallback.scanner.scanBarcode();
            }
            throw new NativeBridgeError(
              "SCANNER_FAILED",
              "Native barcode scan failed",
              err,
            );
          }
        }
        if (options?.allowWebFallback) {
          return fallback.scanner.scanBarcode();
        }
        throw new NativeBridgeError(
          "BRIDGE_UNAVAILABLE",
          "Capacitor BarcodeScanner plugin unavailable",
        );
      },
    },
  };
}

let customBridge: NativeBridge | null = null;
let detectedBridge: NativeBridge | null = null;

export function getNativeBridge(): NativeBridge {
  if (customBridge) return customBridge;
  if (detectedBridge && detectedBridge.platform !== "web") {
    return detectedBridge;
  }

  const platform = detectPlatform();
  if (platform === "tauri") {
    detectedBridge = createTauriBridge();
  } else if (platform === "capacitor") {
    detectedBridge = createCapacitorBridge();
  } else if (!detectedBridge) {
    detectedBridge = createWebBridge();
  }
  return detectedBridge;
}

export function setNativeBridge(bridge: NativeBridge | null): void {
  customBridge = bridge;
  detectedBridge = null;
}

export * from "./types.js";
export { createWebBridge } from "./web.js";

export { captureFrame, encodeJpeg, hasFrontCamera, openCamera, stopCamera } from "./media.js";
