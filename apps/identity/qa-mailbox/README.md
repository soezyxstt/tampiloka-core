# Staging QA mailbox

`tampiloka-qa-mailbox-staging` receives verification mail for exactly three synthetic accounts. Its default Worker entrypoint accepts `POST https://qa-mailbox.internal/messages` with JSON `{recipient, verificationUrl}` from the staging Identity service binding `QA_MAILBOX`. It returns HTTP 204 after capture. The accepted addresses are `qa-owner@tampiloka.invalid`, `qa-cashier@tampiloka.invalid`, and `qa-outside@tampiloka.invalid`.

Each inbox keeps the newest message until its signed expiry, for up to ten minutes. Capture rejects tokens issued in the future. A successful take deletes its token in the same storage transaction and keeps a retry marker until signed expiry. Capture stores only the token. Retrieval reconstructs its staging verification URL without the caller's optional redirect, so Better Auth can verify the token and respond directly.

## Deploy

From the repository root, invoke the command through Tampiloka's authenticated `infisical run` for **staging** with `/platform/vars` and `/platform/secrets`. It uses `CLOUDFLARE_ACCOUNT_ID` and the authorized `CLOUDFLARE_API_TOKEN` in process. Only an operator authorized for staging Worker deployment should run it.

```sh
WRANGLER_SEND_METRICS=false WRANGLER_WRITE_LOGS=false WRANGLER_LOG=none \
  pnpm --filter @tampiloka/identity exec wrangler deploy --config qa-mailbox/wrangler.jsonc
```

## Use from the QA runner

Run under the same staging Infisical paths and disable network tracing, browser recording, and request logging. `openQaMailbox()` in `operator.ts` uses `wrangler.operator.jsonc` and Wrangler's authenticated remote service binding to connect to the named `MailboxOperator` entrypoint. The authorized Node runner passes credentials to Wrangler in memory. The local Miniflare runtime runs with a restricted environment and an empty secret allowlist.

```ts
const mailbox = await openQaMailbox();
try {
  const link = await mailbox.takeVerificationUrl("qa-owner@tampiloka.invalid");
  if (link) {
    const result = await fetch(link, {
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (!result.ok || (await result.json()).status !== true) {
      throw new Error("Staging email verification failed");
    }
  }
} finally {
  await mailbox.dispose();
}
```

Treat the returned URL as a verification secret and keep it in memory. You may poll briefly if the inbox is empty. If a receipt expires, or the runner consumes it and verification fails, trigger a new Better Auth email before trying again.
