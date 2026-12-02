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
  if (deployments.length === 0) return "";
  const versions = deployments[0].versions;
  if (!Array.isArray(versions) || versions.length !== 1 || versions[0].percentage !== 100 ||
      !versionIdPattern.test(versions[0].version_id)) {
    throw new Error("Staging must have one active version before it can be safely replaced");
  }
  return versions[0].version_id;
}

const mode = process.argv[2];
if (mode === "preflight") {
  for (const key of ["DATABASE_URL", "DATABASE_AUTH_TOKEN", "BETTER_AUTH_SECRET", "INTROSPECTION_API_KEY"]) {
    if (!process.env[key]?.trim()) throw new Error(`Missing staging setting ${key}`);
  }
  if (!/^(libsql|https):\/\//.test(process.env.DATABASE_URL) || process.env.BETTER_AUTH_SECRET.length < 32) {
    throw new Error("Staging requires a remote Turso URL and an Identity secret of at least 32 characters");
  }
  if (Boolean(process.env.GOOGLE_CLIENT_ID?.trim()) !== Boolean(process.env.GOOGLE_CLIENT_SECRET?.trim())) {
    throw new Error("Configure both staging Google settings together");
  }
  process.stdout.write(await activeVersion());
} else if (mode === "rollback") {
  const { PREVIOUS_VERSION: previous, DEPLOYED_VERSION: deployed } = process.env;
  if (!previous) {
    console.log("This was the first staging deployment. There is no previous version to restore.");
  } else {
    if (!versionIdPattern.test(previous) || !versionIdPattern.test(deployed ?? "") ||
        previous === deployed || await activeVersion() !== deployed) {
      throw new Error("Staging no longer matches this workflow's deployed version. Inspect deployment history before restoring it.");
    }
    const { payload } = await cloudflareRequest("POST", {
      strategy: "percentage",
      versions: [{ version_id: previous, percentage: 100 }],
      annotations: { "workers/message": "Restore staging after failed Identity smoke checks" },
    });
    if (!payload.success) throw new Error("Cloudflare declined the staging rollback. Inspect the deployment and secret changes.");
    console.log(`Restored staging Worker version ${previous}`);
  }
} else {
  throw new Error("Choose preflight or rollback");
}
