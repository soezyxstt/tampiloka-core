import { WorkspaceFeedbackInputSchema, type WorkspaceFeedbackInput } from "@tampiloka/contracts";
import { composeFetchSignal } from "./fetch-signal.js";

export async function submitWorkspaceFeedback(options: {
  identityBaseUrl: string;
  organizationId: string;
  accessToken: string;
  feedback: WorkspaceFeedbackInput;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}): Promise<{ id: string }> {
  const response = await (options.fetchImpl ?? fetch)(
    new URL(`/v1/organizations/${encodeURIComponent(options.organizationId)}/feedback`, options.identityBaseUrl),
    {
      method: "POST",
      headers: { authorization: `Bearer ${options.accessToken}`, "content-type": "application/json" },
      body: JSON.stringify(WorkspaceFeedbackInputSchema.parse(options.feedback)),
      signal: composeFetchSignal(options.signal, options.timeoutMs),
    },
  );
  if (!response.ok) throw new Error(`Failed to send feedback (${response.status})`);
  const { id } = await response.json() as { id?: unknown };
  if (typeof id !== "string" || !id) throw new Error("Invalid feedback receipt");
  return { id };
}
