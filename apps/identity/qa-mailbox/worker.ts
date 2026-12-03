import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import {
  CAPTURE_URL, TAKE_URL, captureRequest, inboxRequest,
  parseVerificationUrl, readJson, verificationUrl,
  type VerificationMessage,
} from "./contract.js";

const MESSAGE = "message";
const headers = { "cache-control": "no-store", "referrer-policy": "no-referrer" };

type InboxState = Omit<VerificationMessage, "token"> & { token?: string };

function empty(status: number): Response {
  return new Response(null, { status, headers });
}

export class Inbox extends DurableObject {
  async capture(message: VerificationMessage): Promise<void> {
    await this.ctx.storage.transaction(async (txn) => {
      const current = await txn.get<InboxState>(MESSAGE);
      if (current && current.issuedAt >= message.issuedAt) return;
      await txn.put(MESSAGE, message);
      await txn.setAlarm(message.expiresAt);
    });
  }

  async take(): Promise<string | undefined> {
    return this.ctx.storage.transaction(async (txn) => {
      const current = await txn.get<InboxState>(MESSAGE);
      if (!current) return;
      if (current.expiresAt <= Date.now()) {
        await txn.delete(MESSAGE);
        await txn.deleteAlarm();
        return;
      }
      if (!current.token) return;
      // Keep the issuance time until expiry so repeating a delivery cannot reopen a read message.
      await txn.put(MESSAGE, { issuedAt: current.issuedAt, expiresAt: current.expiresAt });
      return current.token;
    });
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.transaction(async (txn) => {
      const current = await txn.get<InboxState>(MESSAGE);
      if (current && current.expiresAt > Date.now()) {
        await txn.setAlarm(current.expiresAt);
      } else {
        await txn.delete(MESSAGE);
      }
    });
  }
}

export class MailboxOperator extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    if (request.url !== TAKE_URL || request.method !== "POST") return empty(404);
    const input = inboxRequest.safeParse(await readJson(request));
    if (!input.success) return empty(400);

    try {
      const token = await this.env.INBOXES.getByName(input.data.recipient).take();
      if (!token) return empty(404);
      return Response.json({ verificationUrl: verificationUrl(token) }, { headers });
    } catch {
      return empty(503);
    }
  }
}

export default {
  async fetch(request, env) {
    if (request.url !== CAPTURE_URL || request.method !== "POST") return empty(404);
    const input = captureRequest.safeParse(await readJson(request));
    if (!input.success) return empty(400);
    const { recipient, verificationUrl } = input.data;
    const message = parseVerificationUrl(verificationUrl, recipient);
    if (!message) return empty(400);

    try {
      await env.INBOXES.getByName(recipient).capture(message);
      return empty(204);
    } catch {
      return empty(503);
    }
  },
} satisfies ExportedHandler<Env>;
