import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { publishArchives } from "./publish-packages.mjs";

const run = promisify(execFile);

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), "core-release-registry-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const packages = new Map();
  const writes = [];
  const failOnce = new Map();
  const lookupFailures = new Map();
  const token = randomUUID();
  const server = createServer(async (request, response) => {
    const name = decodeURIComponent(request.url.slice(1));
    const reply = (status, body) => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (request.headers.authorization !== `Bearer ${token}`) {
      return reply(401, { error: "Unauthorized" });
    }
    if (request.method === "GET") {
      const status = lookupFailures.get(name);
      if (status) return reply(status, { error: "Unexpected lookup error" });
      const versions = packages.get(name);
      return versions ? reply(200, { name, versions }) : reply(404, { error: "Not found" });
    }
    if (request.method === "PUT") {
      const pieces = [];
      for await (const piece of request) pieces.push(piece);
      const body = JSON.parse(Buffer.concat(pieces).toString());
      const version = Object.keys(body.versions)[0];
      writes.push(`${name}@${version}`);
      if (failOnce.delete(name)) return reply(503, { error: "Temporarily unavailable" });
      packages.set(name, { ...packages.get(name), [version]: body.versions[version] });
      return reply(201, { ok: true });
    }
    reply(405, { error: "Method not allowed" });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const { port } = server.address();
  const registry = `http://127.0.0.1:${port}/`;
  const config = join(directory, "npmrc");
  await writeFile(config, `@tampiloka:registry=${registry}\n//127.0.0.1:${port}/:_authToken=\${NODE_AUTH_TOKEN}\n`);
  const env = {
    ...process.env,
    NODE_AUTH_TOKEN: token,
    npm_config_cache: join(directory, "npm-cache"),
    npm_config_userconfig: config,
  };

  async function archive(packageName, version = "1.0.0") {
    const name = `@tampiloka/${packageName}`;
    const source = join(directory, packageName + "-source");
    await mkdir(join(source, "package"), { recursive: true });
    await writeFile(join(source, "package", "package.json"), JSON.stringify({
      name, version, publishConfig: { registry },
    }));
    const file = join(directory, `${packageName}.tgz`);
    await run("tar", ["-czf", file, "-C", source, "package"]);
    const integrity = "sha512-" + createHash("sha512").update(await readFile(file)).digest("base64");
    return { name, version, file, dist: { integrity } };
  }

  return { archive, packages, writes, failOnce, lookupFailures, registry, env };
}

test("resumes a partial release and skips only the version with matching bytes", async (t) => {
  const f = await fixture(t);
  const first = await f.archive("first");
  const second = await f.archive("second");
  f.packages.set(second.name, {
    "0.9.0": { name: second.name, version: "0.9.0", dist: { integrity: "older-version" } },
  });
  f.failOnce.set(second.name, true);

  await assert.rejects(publishArchives(f.registry, [first.file, second.file], f.env), /Registry publish failed/);
  assert.deepEqual(f.writes, ["@tampiloka/first@1.0.0", "@tampiloka/second@1.0.0"]);

  await publishArchives(f.registry, [first.file, second.file], f.env);
  assert.deepEqual(f.writes, ["@tampiloka/first@1.0.0", "@tampiloka/second@1.0.0", "@tampiloka/second@1.0.0"]);
});

test("fails before publishing when any exact version conflicts or lookup fails", async (t) => {
  const f = await fixture(t);
  const absent = await f.archive("absent");
  const conflict = await f.archive("conflict");
  f.packages.set(conflict.name, {
    [conflict.version]: { ...conflict, dist: { integrity: absent.dist.integrity } },
  });

  await assert.rejects(publishArchives(f.registry, [absent.file, conflict.file], f.env), /Registry integrity differs/);
  assert.deepEqual(f.writes, []);

  f.lookupFailures.set(conflict.name, 401);
  await assert.rejects(publishArchives(f.registry, [absent.file, conflict.file], f.env), /HTTP 401/);
  f.lookupFailures.set(conflict.name, 404);
  await assert.rejects(publishArchives(f.registry, [absent.file, conflict.file], f.env), /Unrecognized registry response/);
  assert.deepEqual(f.writes, []);
});
