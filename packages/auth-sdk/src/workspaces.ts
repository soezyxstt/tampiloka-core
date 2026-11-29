import {
  WorkspaceContextSchema,
  type LastWorkspacePreference,
  type WorkspaceContext,
} from "@tampiloka/contracts";

export interface FetchWorkspacesOptions {
  identityBaseUrl: string;
  accessToken?: string;
  cookie?: string;
  returnTo?: string;
  lastWorkspace?: LastWorkspacePreference;
  fetchImpl?: typeof fetch;
}

export async function fetchMyWorkspaces(
  options: FetchWorkspacesOptions,
): Promise<WorkspaceContext> {
  const fetchFn = options.fetchImpl ?? fetch;
  const url = new URL("/v1/me/workspaces", options.identityBaseUrl);
  if (options.returnTo) url.searchParams.set("returnTo", options.returnTo);
  if (options.lastWorkspace?.organizationId) {
    url.searchParams.set("lastOrgId", options.lastWorkspace.organizationId);
  }
  if (options.lastWorkspace?.outletId) {
    url.searchParams.set("lastOutletId", options.lastWorkspace.outletId);
  }
  if (options.lastWorkspace?.serviceInstanceId) {
    url.searchParams.set(
      "lastServiceId",
      options.lastWorkspace.serviceInstanceId,
    );
  }

  const headers: Record<string, string> = {};
  if (options.accessToken) {
    headers.authorization = `Bearer ${options.accessToken}`;
  }
  if (options.cookie) {
    headers.cookie = options.cookie;
  }

  const res = await fetchFn(url.toString(), {
    method: "GET",
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    throw new Error(`Failed to fetch workspaces (${res.status})`);
  }

  return WorkspaceContextSchema.parse(await res.json());
}
