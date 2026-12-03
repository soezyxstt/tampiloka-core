import { once } from "node:events";
import { copyFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { TAKE_URL } from "./contract.js";
import { createOperatorRuntime } from "./operator-runtime.mjs";

it.each([".dev.vars", "process.env"])("excludes operator credentials from Miniflare when Wrangler reads %s", async (source) => {
  const dir = await mkdtemp(join(tmpdir(), "qa-mailbox-operator-"));
  const config = join(dir, "wrangler.operator.jsonc");
  const key = "CLOUDFLARE_API_TOKEN";
  const sentinel = "synthetic-qa-operator-secret";
  try {
    await copyFile(new URL("./wrangler.operator.jsonc", import.meta.url), config);
    vi.stubEnv("WRANGLER_LOG", "none");
    vi.stubEnv("CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV", "true");
    vi.stubEnv("CLOUDFLARE_INCLUDE_PROCESS_ENV", source === "process.env" ? "true" : "false");
    vi.stubEnv(key, source === "process.env" ? sentinel : undefined);
    if (source === ".dev.vars") await writeFile(join(dir, source), `${key}=${sentinel}\n`, { mode: 0o600 });

    const runtime = createOperatorRuntime(config);
    try {
      const env = await runtime.getBindings();
      expect(Object.keys(env)).toEqual(["QA_MAILBOX_OPERATOR"]);
    } finally {
      await runtime.dispose();
    }
  } finally {
    vi.unstubAllEnvs();
    await rm(dir, { recursive: true, force: true });
  }
});

it("forwards a take through the configured private service binding", async () => {
  const dir = await mkdtemp(join(tmpdir(), "qa-mailbox-operator-"));
  let received: { method?: string; binding?: string | string[]; url?: string | string[] } | undefined;
  const remote = createServer((request, response) => {
    received = {
      method: request.method,
      binding: request.headers["mf-binding"],
      url: request.headers["mf-url"],
    };
    request.resume();
    response.writeHead(404).end();
  });
  remote.listen(0, "127.0.0.1");
  try {
    await once(remote, "listening");
    const address = remote.address();
    if (!address || typeof address === "string") throw new Error("Missing test proxy address");
    const connection = new URL(`http://127.0.0.1:${address.port}`) as
      NonNullable<Parameters<typeof createOperatorRuntime>[1]>;
    const config = join(dir, "wrangler.operator.jsonc");
    await copyFile(new URL("./wrangler.operator.jsonc", import.meta.url), config);
    const runtime = createOperatorRuntime(config, connection);
    try {
      const env = await runtime.getBindings<{ QA_MAILBOX_OPERATOR: Fetcher }>();
      const response = await env.QA_MAILBOX_OPERATOR.fetch(TAKE_URL, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ recipient: "qa-owner@tampiloka.invalid" }),
      });
      expect(response.status).toBe(404);
      expect(received).toEqual({ method: "POST", binding: "QA_MAILBOX_OPERATOR", url: TAKE_URL });
    } finally {
      await runtime.dispose();
    }
  } finally {
    try {
      await new Promise<void>((resolve) => remote.close(() => resolve()));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
});
