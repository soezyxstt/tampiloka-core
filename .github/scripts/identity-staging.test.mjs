import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const source = await readFile(new URL("./identity-staging.mjs", import.meta.url), "utf8");
const previous = "10000000-0000-4000-8000-000000000001";
const candidate = "10000000-0000-4000-8000-000000000002";
const unrelated = "10000000-0000-4000-8000-000000000003";

function stagingFixture(initialVersion) {
  const writes = [];
  const env = {
    CLOUDFLARE_ACCOUNT_ID: "1".repeat(32),
    CLOUDFLARE_API_TOKEN: "test-token",
    DATABASE_URL: "libsql://staging.test",
    DATABASE_AUTH_TOKEN: "test-token",
    BETTER_AUTH_SECRET: "a".repeat(32),
    INTROSPECTION_API_KEY: "test-key",
    GOOGLE_SIGN_IN_ENABLED: "false",
    PREVIOUS_VERSION: previous,
    CANDIDATE_VERSION: candidate,
  };
  let version = initialVersion;
  return {
    writes,
    async run(mode, { settings = {}, losesResponse = false } = {}) {
      let stdout = "";
      await runInNewContext(`(async () => {${source}})()`, {
        process: {
          env: { ...env, ...settings },
          argv: ["node", "identity-staging.mjs", mode],
          stdout: { write: (line) => { stdout += line; } },
        },
        console: { log() {} },
        AbortSignal,
        async fetch(url, { method, body }) {
          assert.match(url, /\/workers\/scripts\/tampiloka-identity-staging\/deployments$/);
          if (method === "POST") {
            version = JSON.parse(body).versions[0].version_id;
            writes.push(version);
            if (losesResponse) throw new Error("Activation response lost");
            return Response.json({ success: true });
          }
          if (version === null) return Response.json({ errors: [{ code: 10007 }] }, { status: 404 });
          return Response.json({ success: true, result: {
            deployments: [{ versions: [{ version_id: version, percentage: 100 }] }],
          } });
        },
      });
      return stdout;
    },
  };
}

test("bootstrap is permitted only for a missing Worker after validating staging configuration", async () => {
  const missing = stagingFixture(null);
  assert.equal(await missing.run("preflight"), "");
  await missing.run("bootstrap");
  const existing = stagingFixture(previous);
  assert.equal(await existing.run("preflight"), previous);
  await assert.rejects(existing.run("bootstrap"), /already exists/);
  await assert.rejects(existing.run("preflight", { settings: { GOOGLE_SIGN_IN_ENABLED: "true" } }), /both staging Google/);
  assert.deepEqual(existing.writes, []);
});

test("restores the previous version when activation changed traffic but its response failed", async () => {
  const staging = stagingFixture(previous);
  await assert.rejects(staging.run("activate", { losesResponse: true }), /response lost/);
  await staging.run("rollback");
  assert.deepEqual(staging.writes, [candidate, previous]);
});

test("restores the previous version when domain activation or smoke verification fails", async () => {
  const staging = stagingFixture(previous);
  await staging.run("activate");
  await staging.run("rollback");
  assert.deepEqual(staging.writes, [candidate, previous]);
});

test("leaves the previous version alone if activation never reached Cloudflare and refuses unrelated versions", async () => {
  const staging = stagingFixture(previous);
  await staging.run("rollback");
  assert.deepEqual(staging.writes, []);
  const changed = stagingFixture(unrelated);
  await assert.rejects(changed.run("activate"), /changed after preflight/);
  await assert.rejects(changed.run("rollback"), /no longer matches/);
  assert.deepEqual(changed.writes, []);
});
