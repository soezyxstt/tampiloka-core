import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { MessageChannel, Worker } from "node:worker_threads";
import { z } from "zod";
import { TAKE_URL, parseVerificationUrl, recipientSchema, verificationUrl } from "./contract.js";

export type QaRecipient = z.infer<typeof recipientSchema>;

const operatorConfig = fileURLToPath(new URL("./wrangler.operator.jsonc", import.meta.url));
const resultSchema = z.object({ verificationUrl: z.string() }).strict();

// Keep OS paths and network settings available without forwarding the runner's application secrets.
const runtimeEnvKeys = [
  "PATH", "HOME", "USERPROFILE", "SystemRoot", "TEMP", "TMP", "TMPDIR",
  "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy",
  "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
];

export async function openQaMailbox() {
  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
  const apiToken = process.env.CLOUDFLARE_API_TOKEN;
  if (!accountId || !/^[a-f0-9]{32}$/i.test(accountId) || !apiToken?.trim()) {
    throw new Error("QA mailbox requires the Tampiloka staging Cloudflare operator credentials");
  }

  const env = Object.fromEntries(runtimeEnvKeys.map((key) => [key, process.env[key]])
    .filter((entry): entry is [string, string] => entry[1] !== undefined));
  env.WRANGLER_SEND_METRICS = "false";
  env.WRANGLER_WRITE_LOGS = "false";
  env.WRANGLER_LOG = "none";

  // Wrangler authenticates in this Node thread using in-memory credentials. Its workerd
  // subprocesses inherit only the restricted environment, which does not contain them.
  let worker: Worker | undefined;
  try {
    worker = new Worker(new URL("./operator-runtime.mjs", import.meta.url), {
      env,
      execArgv: [],
      stdout: true,
      stderr: true,
      workerData: { qaMailboxOperator: true, accountId, apiToken, configPath: operatorConfig, takeUrl: TAKE_URL },
    });
    worker.stdout.resume();
    worker.stderr.resume();
    worker.on("error", () => {});
    await once(worker, "message", { signal: AbortSignal.timeout(30_000) });
  } catch {
    await worker?.terminate().catch(() => {});
    throw new Error("Could not open the private staging QA mailbox");
  }
  const proxy = worker;

  async function request(recipient?: QaRecipient): Promise<unknown> {
    const { port1, port2 } = new MessageChannel();
    try {
      proxy.postMessage({ recipient, port: port2 }, [port2]);
      const [result] = await once(port1, "message", { signal: AbortSignal.timeout(15_000) });
      return result;
    } finally {
      port1.close();
      port2.close();
    }
  }

  let closing: Promise<void> | undefined;
  return {
    async takeVerificationUrl(recipient: QaRecipient): Promise<string | undefined> {
      if (!recipientSchema.safeParse(recipient).success) throw new Error("Invalid staging QA recipient");
      try {
        if (closing || proxy.threadId === -1) throw new Error();
        const result = await request(recipient);
        if (result === null) return;
        const { verificationUrl: link } = resultSchema.parse(result);
        const message = parseVerificationUrl(link, recipient);
        if (message) return verificationUrl(message.token);
      } catch {
        throw new Error("Could not read the private staging QA mailbox");
      }
    },
    dispose(): Promise<void> {
      return closing ??= request().then((result) => {
        if (result !== true) throw new Error();
      }).finally(() => proxy.terminate()).catch(() => {
        throw new Error("Could not close the private staging QA mailbox");
      });
    },
  };
}
