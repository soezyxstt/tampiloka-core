import { describe, expect, it } from "vitest";
import {
  NativeBridgeError,
  createWebBridge,
  detectPlatform,
  getNativeBridge,
  setNativeBridge,
} from "./index.js";

describe("@tampiloka/native-bridge", () => {
  it("defaults to web platform and persists keys in storage", async () => {
    setNativeBridge(null);
    expect(detectPlatform()).toBe("web");

    const bridge = getNativeBridge();
    expect(bridge.platform).toBe("web");

    await bridge.storage.set("last_org", "org_gulapadi");
    expect(await bridge.storage.get("last_org")).toBe("org_gulapadi");
    await bridge.storage.remove("last_org");
    expect(await bridge.storage.get("last_org")).toBeNull();
  });

  it("isolates per-instance memory storage on web bridge", async () => {
    const bridgeA = createWebBridge();
    const bridgeB = createWebBridge();
    await bridgeA.storage.set("token", "secret-a");
    expect(await bridgeA.storage.get("token")).toBe("secret-a");
    expect(await bridgeB.storage.get("token")).toBeNull();
  });

  it("re-detects native platform if globals appear later and propagates typed printer/scanner errors", async () => {
    setNativeBridge(null);
    expect(getNativeBridge().platform).toBe("web");

    const g = globalThis as Record<string, unknown>;
    g.__TAURI_INTERNALS__ = {
      invoke: async () => {
        throw new Error("hardware disconnected");
      },
    };

    try {
      const nativeBridge = getNativeBridge();
      expect(nativeBridge.platform).toBe("tauri");

      await expect(
        nativeBridge.printer.printReceipt({ title: "Receipt #1" }),
      ).rejects.toMatchObject({
        name: "NativeBridgeError",
        code: "PRINTER_FAILED",
      });

      await expect(nativeBridge.scanner.scanBarcode()).rejects.toBeInstanceOf(
        NativeBridgeError,
      );

      // Explicit opt-in web fallback still resolves.
      await expect(
        nativeBridge.printer.printReceipt(
          { title: "Receipt #1" },
          { allowWebFallback: true },
        ),
      ).resolves.toBeUndefined();
      await expect(
        nativeBridge.scanner.scanBarcode({ allowWebFallback: true }),
      ).resolves.toBeNull();
    } finally {
      delete g.__TAURI_INTERNALS__;
      setNativeBridge(null);
    }
  });

  it("supports custom bridge injection for testing or native overrides", () => {
    const custom = createWebBridge();
    setNativeBridge(custom);
    expect(getNativeBridge()).toBe(custom);
    setNativeBridge(null);
  });
});
