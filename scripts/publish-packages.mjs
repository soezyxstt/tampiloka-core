import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const TAR_TIMEOUT_MS = 15_000;
const NPM_CONFIG_TIMEOUT_MS = 15_000;
const NPM_PUBLISH_TIMEOUT_MS = 120_000;

function registryUrl(value) {
  const url = new URL(value);
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (
    (url.protocol !== "https:" && !(local && url.protocol === "http:")) ||
    url.username || url.password || url.search || url.hash
  ) {
    throw new Error("Invalid package registry URL.");
  }
  if (!url.pathname.endsWith("/")) url.pathname += "/";
  return url;
}

async function readArchive(file, registry) {
  file = resolve(file);
  const { stdout } = await run("tar", ["-xOf", file, "package/package.json"], {
    timeout: TAR_TIMEOUT_MS,
    killSignal: "SIGTERM",
  });
  const manifest = JSON.parse(stdout);
  const { name, version } = manifest;
  if (
    typeof name !== "string" || !/^@tampiloka\/[a-z0-9][a-z0-9._-]*$/.test(name) ||
    typeof version !== "string" || !/^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(version) ||
    manifest.private || registryUrl(manifest.publishConfig?.registry).href !== registry.href
  ) {
    throw new Error("Archive metadata does not match the Core release registry.");
  }
  const integrity = "sha512-" + createHash("sha512").update(await readFile(file)).digest("base64");
  return { file, name, version, integrity, spec: `${name}@${version}` };
}

async function shouldPublish(archive, registry, token) {
  const url = new URL(archive.name.replace("/", "%2f"), registry);
  const response = await fetch(url, {
    headers: { accept: "application/json", authorization: `Bearer ${token}`, "cache-control": "no-cache" },
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  }).catch(() => {
    throw new Error(`Registry lookup failed for ${archive.spec}.`);
  });
  if (!response.ok && response.status !== 404) {
    throw new Error(`Registry lookup failed for ${archive.spec} (HTTP ${response.status}).`);
  }
  const metadata = await response.json().catch(() => null);
  if (
    response.status === 404 && typeof metadata?.error === "string" &&
    /^(?:package )?not found\.?$/i.test(metadata.error)
  ) return true;
  if (
    !response.ok || metadata?.name !== archive.name ||
    !metadata.versions || typeof metadata.versions !== "object" || Array.isArray(metadata.versions)
  ) {
    throw new Error(`Unrecognized registry response for ${archive.spec}.`);
  }
  if (!Object.hasOwn(metadata.versions, archive.version)) return true;

  const published = metadata.versions[archive.version];
  if (
    published?.name !== archive.name || published.version !== archive.version ||
    published.dist?.integrity !== archive.integrity
  ) {
    throw new Error(`Registry integrity differs for ${archive.spec}.`);
  }
  return false;
}

export async function publishArchives(registryValue, files, env = process.env) {
  const registry = registryUrl(registryValue);
  const token = env.NODE_AUTH_TOKEN;
  if (!token || !files.length) throw new Error("Publishing requires registry authentication and package archives.");

  const archives = [];
  const seen = new Set();
  for (const file of files) {
    const archive = await readArchive(file, registry);
    if (seen.has(archive.spec)) throw new Error(`Duplicate archive for ${archive.spec}.`);
    seen.add(archive.spec);
    archives.push(archive);
  }

  const cwd = dirname(archives[0].file);
  const { stdout } = await run("npm", ["config", "get", "@tampiloka:registry", "--logs-max=0"], {
    cwd,
    env,
    timeout: NPM_CONFIG_TIMEOUT_MS,
    killSignal: "SIGTERM",
  });
  const scopedRegistry = stdout.trim();
  if (scopedRegistry !== "undefined" && registryUrl(scopedRegistry).href !== registry.href) {
    throw new Error("The npm scope is configured for a different registry.");
  }

  const pending = [];
  for (const archive of archives) {
    if (await shouldPublish(archive, registry, token)) pending.push(archive);
    else process.stdout.write(`Already published with matching integrity: ${archive.spec}\n`);
  }
  for (const archive of pending) {
    await run("npm", [
      "publish", archive.file, "--registry", registry.href, "--ignore-scripts", "--logs-max=0", "--fetch-retries=0",
    ], {
      cwd,
      env,
      timeout: NPM_PUBLISH_TIMEOUT_MS,
      killSignal: "SIGTERM",
    }).catch(() => {
      throw new Error(`Registry publish failed for ${archive.spec}. A retry will verify the uploaded versions first.`);
    });
    process.stdout.write(`Published ${archive.spec}\n`);
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  publishArchives(process.argv[2], process.argv.slice(3)).catch((error) => {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  });
}
