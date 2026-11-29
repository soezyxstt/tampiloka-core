import { describe, expect, it } from "vitest";
import {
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

  it("supports custom bridge injection for testing or native overrides", () => {
    const custom = createWebBridge();
    setNativeBridge(custom);
    expect(getNativeBridge()).toBe(custom);
    setNativeBridge(null);
  });
});
