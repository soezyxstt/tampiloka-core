const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: apiToken } = process.env;
const workerName = "tampiloka-identity-staging";
const versionIdPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

if (!account || !/^[0-9a-f]{32}$/i.test(account) || !apiToken?.trim()) {
  throw new Error("Configure the Cloudflare staging account and deploy token");
}

const endpoint = `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${workerName}/deployments`;

async function cloudflareRequest(method, body) {
  const response = await fetch(endpoint, {
    method,
    body: body && JSON.stringify(body),
    headers: { authorization: `Bearer ${apiToken}`, "content-type": "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(15_000),
  });
  return { status: response.status, payload: await response.json() };
}

async function activeVersion() {
  const { status, payload } = await cloudflareRequest("GET");
  if (status === 404 && payload.errors?.some(({ code }) => code === 10007 || code === 10090)) {
    return "";
  }
  const deployments = payload.result?.deployments;
  if (!payload.success || !Array.isArray(deployments)) {
    throw new Error("Cannot inspect the existing staging Worker deployment");
  }
  const versions = deployments[0]?.versions;
  if (!Array.isArray(versions) || versions.length !== 1 || versions[0].percentage !== 100 ||
      !versionIdPattern.test(versions[0].version_id)) {
    throw new Error("Staging must have one active version before it can be safely replaced");
  }
  return versions[0].version_id;
}

async function serveVersion(version, message) {
  const { payload } = await cloudflareRequest("POST", {
    strategy: "percentage",
    versions: [{ version_id: version, percentage: 100 }],
    annotations: { "workers/message": message },
  });
  if (!payload.success) throw new Error("Cloudflare declined the staging Worker deployment");
}

const mode = process.argv[2];
if (mode === "preflight") {
  for (const key of ["DATABASE_URL", "DATABASE_AUTH_TOKEN", "BETTER_AUTH_SECRET", "INTROSPECTION_API_KEY"]) {
    if (!process.env[key]?.trim()) throw new Error(`Missing staging setting ${key}`);
  }
  if (!/^(libsql|https):\/\//.test(process.env.DATABASE_URL) || process.env.BETTER_AUTH_SECRET.length < 32) {
    throw new Error("Staging requires a remote Turso URL and an Identity secret of at least 32 characters");
  }
  const google = process.env.GOOGLE_SIGN_IN_ENABLED;
  if (google !== "true" && google !== "false") throw new Error("Set GOOGLE_SIGN_IN_ENABLED to true or false");
  if (google === "true" && (!process.env.GOOGLE_CLIENT_ID?.trim() || !process.env.GOOGLE_CLIENT_SECRET?.trim())) {
    throw new Error("Configure both staging Google settings when Google sign-in is enabled");
  }
  process.stdout.write(await activeVersion());
} else if (mode === "bootstrap") {
  if (await activeVersion() !== "") throw new Error("The staging Worker already exists. Restart the release.");
} else if (mode === "activate" || mode === "rollback") {
  const { PREVIOUS_VERSION: previous, CANDIDATE_VERSION: candidate } = process.env;
  if (!versionIdPattern.test(previous ?? "") || !versionIdPattern.test(candidate ?? "") || previous === candidate) {
    throw new Error("Staging version IDs are missing or invalid");
  }
  const current = await activeVersion();
  if (mode === "activate") {
    if (current !== previous) throw new Error("The staging version changed after preflight. Restart the release.");
    await serveVersion(candidate, "Activate tested Identity staging candidate");
  } else if (current === candidate) {
    await serveVersion(previous, "Restore staging after a failed Identity release");
    console.log(`Restored staging Worker version ${previous}`);
  } else if (current !== previous) {
    throw new Error("Staging no longer matches this workflow's candidate. Inspect deployment history before restoring it.");
  }
} else {
  throw new Error("Choose preflight, bootstrap, activate, or rollback");
}
