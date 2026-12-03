// @ts-check
import { parentPort, workerData } from "node:worker_threads";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { maybeStartOrUpdateRemoteProxySession, unstable_getMiniflareWorkerOptions } from "wrangler";

/** @typedef {import("wrangler").RemoteProxySession["remoteProxyConnectionString"]} ProxyConnection */

/**
 * @param {string} configPath
 * @param {ProxyConnection} [remoteProxyConnectionString]
 */
export function createOperatorRuntime(configPath, remoteProxyConnectionString) {
  const { workerOptions: { modulesRules: _rules, ...workerOptions }, externalWorkers } =
    unstable_getMiniflareWorkerOptions(configPath, undefined, {
      remoteProxyConnectionString,
    });
  if (Object.keys(workerOptions.bindings ?? {}).length !== 0) {
    throw new Error("Unexpected variables in the private QA mailbox proxy");
  }
  return new Miniflare(convertV4MiniflareOptions({
    workers: [{
      ...workerOptions,
      modules: true,
      script: "export default { fetch() { return new Response(null, { status: 404 }); } };",
    }, ...externalWorkers],
  }));
}

if (parentPort && workerData?.qaMailboxOperator === true) {
  const { accountId, apiToken, configPath, takeUrl } = workerData;
  const remote = await maybeStartOrUpdateRemoteProxySession({ path: configPath }, null, async () => ({
    accountId,
    apiToken: { apiToken },
  }));
  if (!remote) throw new Error("Missing private QA mailbox binding");

  /** @type {Miniflare | undefined} */
  let runtime;
  try {
    runtime = createOperatorRuntime(configPath, remote.session.remoteProxyConnectionString);
    const bindings = await runtime.getBindings();
    const mailbox = /** @type {Fetcher} */ (bindings.QA_MAILBOX_OPERATOR);
    parentPort.on("message", async ({ recipient, port }) => {
      try {
        if (recipient === undefined) {
          const results = await Promise.allSettled([runtime?.dispose(), remote.session.dispose()]);
          port.postMessage(results.every(({ status }) => status === "fulfilled"));
          return;
        }
        const response = await mailbox.fetch(takeUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ recipient }),
          redirect: "error",
          signal: AbortSignal.timeout(15_000),
        });
        if (response.status === 404) port.postMessage(null);
        else if (response.status === 200) port.postMessage(await response.json());
        else port.postMessage(false);
      } catch {
        port.postMessage(false);
      } finally {
        port.close();
      }
    });
    parentPort.postMessage(true);
  } catch {
    await Promise.allSettled([runtime?.dispose(), remote.session.dispose()]);
    throw new Error("Could not start the private QA mailbox proxy");
  }
}
