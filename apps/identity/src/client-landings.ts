import { and, eq, or } from "drizzle-orm";
import { CreateOutletInputSchema, evaluateRoleAccess, type TampilokaRole } from "@tampiloka/contracts";
import { z } from "zod";
import type { IdentityDb } from "./db/index.js";
import { serviceHostnameIsClaimed, type IdentityTransaction } from "./service-hosts.js";
import {
  clientLandings,
  memberships,
  oauthClient,
  organizations,
  outlets,
  roleAssignments,
  serviceDomains,
  serviceInstances,
} from "./db/schema.js";

export const ClientLandingProjectId = z.string().uuid();
export const ClientLandingServiceType = z.enum(["landing", "cafe"]);
export const ClientLandingOutletSlug = z.string().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/).min(2).max(64);
export const ClientLandingInput = z.object({
  origin: z.string().max(270),
  serviceType: ClientLandingServiceType.default("landing"),
  primaryOutletSlug: ClientLandingOutletSlug.optional(),
  expectedOutletId: z.string().min(1).max(112).optional(),
  label: z.string().trim().min(2).max(100),
  outlets: z.array(CreateOutletInputSchema).max(50).superRefine((items, context) => {
    const slugs = new Set<string>();
    for (const [index, outlet] of items.entries()) {
      if (slugs.has(outlet.slug)) {
        context.addIssue({ code: "custom", path: [index, "slug"], message: "Duplicate outlet slug" });
      }
      slugs.add(outlet.slug);
    }
  }),
}).strict().refine((input) => input.serviceType !== "cafe" ||
  Boolean(input.expectedOutletId && input.outlets.some((outlet) => outlet.slug === input.primaryOutletSlug)),
  { message: "Cafe requires its primary outlet and expected Core ID" });

export const LANDING_SCOPES = ["openid", "profile"];

export function isClientLandingOrigin(origin: string, suffixes: readonly string[]): boolean {
  try {
    const url = new URL(origin);
    return (
      url.protocol === "https:" && origin === url.origin && !url.port &&
      /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(url.hostname) &&
      suffixes.some((suffix) => (
        /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(suffix) &&
        url.hostname.endsWith("." + suffix)
      ))
    );
  } catch {
    return false;
  }
}

export async function matchesProvisioningKey(expected: string, actual: string): Promise<boolean> {
  if (!actual || actual.length > 512) return false;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(expected), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"],
  );
  const challenge = encoder.encode(actual);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(expected));
  return crypto.subtle.verify("HMAC", key, signature, challenge);
}

export class LandingRegistrationError extends Error {
  constructor(readonly status: 403 | 409, code: string) {
    super(code);
  }
}

type ClientLandingInput = z.infer<typeof ClientLandingInput>;

export async function registerClientLanding({
  db, actorId, orgId, projectId, origin, serviceType, primaryOutletSlug, input,
}: {
  db: IdentityDb;
  actorId: string;
  orgId: string;
  projectId: string;
  origin: string;
  serviceType: z.infer<typeof ClientLandingServiceType>;
  primaryOutletSlug?: string;
  input?: ClientLandingInput;
}) {
  async function register(tx: IdentityDb | IdentityTransaction) {
    const [membership] = await tx.select({ id: memberships.id })
      .from(memberships)
      .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
      .where(and(
        eq(memberships.organizationId, orgId),
        eq(memberships.userId, actorId),
        eq(memberships.status, "active"),
        eq(organizations.status, "active"),
      ));

    const roles = await tx.select().from(roleAssignments)
      .where(and(eq(roleAssignments.organizationId, orgId), eq(roleAssignments.userId, actorId)));
    if (!membership || !evaluateRoleAccess({
      assignments: roles.map((role) => ({
        ...role,
        role: role.role as TampilokaRole,
        permissions: [],
      })),
      organizationId: orgId,
      requireOrgWide: true,
      allowedRoles: ["owner", "admin"],
    }).allowed) {
      throw new LandingRegistrationError(403, "FORBIDDEN");
    }

    const existing = await tx.select().from(clientLandings)
      .where(or(eq(clientLandings.projectId, projectId), eq(clientLandings.origin, origin)));
    if (existing.some((landing) => (
      landing.projectId !== projectId || landing.organizationId !== orgId || landing.origin !== origin
    ))) {
      throw new LandingRegistrationError(409, "CLIENT_LANDING_CONFLICT");
    }

    const serviceId = `svc_${serviceType}_${projectId}`;
    const hostname = new URL(origin).hostname;
    const [domain] = await tx.select().from(serviceDomains).where(eq(serviceDomains.hostname, hostname));
    if (await serviceHostnameIsClaimed(tx, hostname, serviceId)) {
      throw new LandingRegistrationError(409, "CLIENT_LANDING_DOMAIN_IN_USE");
    }
    const defaultOutletId = (slug: string) => `out_${projectId.replaceAll("-", "")}_${slug}`;
    const selected = primaryOutletSlug ? (await tx.select().from(outlets)
      .where(and(eq(outlets.organizationId, orgId), eq(outlets.slug, primaryOutletSlug))))[0] : undefined;
    if (selected && selected.status !== "active") {
      throw new LandingRegistrationError(409, "CLIENT_LANDING_OUTLET_INACTIVE");
    }
    const outletId = primaryOutletSlug ? selected?.id || defaultOutletId(primaryOutletSlug) : null;
    if (serviceType === "cafe" && input && input.expectedOutletId !== outletId) {
      throw new LandingRegistrationError(409, "CLIENT_LANDING_OUTLET_ID_CHANGED");
    }
    const clientId = `tampiloka-landing-${projectId}`;
    const redirectUri = `${origin}/auth/callback`;
    const result = {
      projectId, organizationId: orgId, origin, serviceType, serviceId, clientId, redirectUri, outletId,
      registered: existing.length > 0,
    };
    const [service] = await tx.select().from(serviceInstances).where(eq(serviceInstances.id, serviceId));
    const [client] = await tx.select().from(oauthClient).where(eq(oauthClient.clientId, clientId));
    if (result.registered) {
      if (existing[0].serviceId !== serviceId) throw new LandingRegistrationError(409, "CLIENT_LANDING_SERVICE_TYPE_CHANGED");
      if (
        service?.status !== "active" || service.organizationId !== orgId ||
        service.baseUrl !== origin || service.serviceType !== serviceType ||
        !client || client.disabled || client.clientSecret ||
        client.tokenEndpointAuthMethod !== "none" || !client.requirePKCE ||
        client.redirectUris.length !== 1 || client.redirectUris[0] !== redirectUri ||
        client.grantTypes?.join(" ") !== "authorization_code" ||
        client.scopes?.join(" ") !== LANDING_SCOPES.join(" ")
      ) throw new LandingRegistrationError(409, "CLIENT_LANDING_REGISTRATION_CHANGED");
    } else if (service || client) {
      throw new LandingRegistrationError(409, "CLIENT_LANDING_IDENTIFIER_IN_USE");
    }
    if (!input) return result;

    const now = new Date();
    for (const outlet of input.outlets) {
      await tx.insert(outlets).values({
        id: defaultOutletId(outlet.slug),
        organizationId: orgId,
        name: outlet.name,
        slug: outlet.slug,
        timezone: outlet.timezone,
        status: "active",
        createdAt: now.toISOString(),
      }).onConflictDoNothing({ target: [outlets.organizationId, outlets.slug] });
      const [stored] = await tx.select().from(outlets)
        .where(and(eq(outlets.organizationId, orgId), eq(outlets.slug, outlet.slug)));
      if (stored?.status !== "active" || stored.name !== outlet.name || stored.timezone !== outlet.timezone) {
        throw new LandingRegistrationError(409, "CLIENT_LANDING_OUTLET_CONFLICT");
      }
    }

    if (result.registered) {
      if (service?.label !== input.label) {
        await tx.update(serviceInstances).set({ label: input.label }).where(eq(serviceInstances.id, serviceId));
        await tx.update(oauthClient).set({ name: input.label, updatedAt: now }).where(eq(oauthClient.clientId, clientId));
      }
      if (!domain) {
        await tx.insert(serviceDomains).values({ hostname, serviceInstanceId: serviceId, createdAt: now.toISOString() });
      }
      return result;
    }
    await tx.insert(serviceInstances).values({
      id: serviceId,
      organizationId: orgId,
      serviceType,
      label: input.label,
      baseUrl: origin,
      status: "active",
      metadataJson: JSON.stringify({ projectId, redirectUri }),
      createdAt: now.toISOString(),
    });
    await tx.insert(serviceDomains).values({ hostname, serviceInstanceId: serviceId, createdAt: now.toISOString() });
    await tx.insert(oauthClient).values({
      id: crypto.randomUUID(),
      clientId,
      name: input.label,
      uri: origin,
      applicationType: "web",
      redirectUris: [redirectUri],
      responseTypes: ["code"],
      grantTypes: ["authorization_code"],
      tokenEndpointAuthMethod: "none",
      requirePKCE: true,
      skipConsent: true,
      scopes: LANDING_SCOPES,
      createdAt: now,
      updatedAt: now,
    });
    await tx.insert(clientLandings).values({ projectId, organizationId: orgId, origin, serviceId, clientId });
    return { ...result, registered: true };
  }

  return input ? db.transaction(register) : register(db);
}
