import { fileURLToPath } from "node:url";
import { z } from "zod";
import { TAKE_URL, parseVerificationUrl, recipientSchema, verificationUrl } from "./contract.js";

export type QaRecipient = z.infer<typeof recipientSchema>;

const operatorConfig = fileURLToPath(new URL("./wrangler.operator.jsonc", import.meta.url));
const resultSchema = z.object({ verificationUrl: z.string() }).strict();

export async function openQaMailbox() {
  if (!/^[a-f0-9]{32}$/i.test(process.env.CLOUDFLARE_ACCOUNT_ID ?? "") ||
      !process.env.CLOUDFLARE_API_TOKEN?.trim()) {
    throw new Error("QA mailbox requires the Tampiloka staging Cloudflare operator credentials");
  }

  process.env.WRANGLER_SEND_METRICS = "false";
  process.env.WRANGLER_WRITE_LOGS = "false";
  process.env.WRANGLER_LOG = "none";

  const { getPlatformProxy } = await import("wrangler");
  const { env, dispose } = await getPlatformProxy<{ QA_MAILBOX_OPERATOR: Fetcher }>({
    configPath: operatorConfig,
    envFiles: [],
    persist: false,
  }).catch(() => { throw new Error("Could not open the private staging QA mailbox"); });

  return {
    async takeVerificationUrl(recipient: QaRecipient): Promise<string | undefined> {
      if (!recipientSchema.safeParse(recipient).success) throw new Error("Invalid staging QA recipient");
      try {
        const response = await env.QA_MAILBOX_OPERATOR.fetch(TAKE_URL, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ recipient }),
          redirect: "error",
          signal: AbortSignal.timeout(15_000),
        });
        if (response.status === 404) return;
        if (response.status !== 200) throw new Error();
        const result = resultSchema.parse(await response.json());
        const message = parseVerificationUrl(result.verificationUrl, recipient);
        if (message) return verificationUrl(message.token);
      } catch {
        throw new Error("Could not read the private staging QA mailbox");
      }
    },
    async dispose(): Promise<void> {
      await dispose().catch(() => { throw new Error("Could not close the private staging QA mailbox"); });
    },
  };
}
