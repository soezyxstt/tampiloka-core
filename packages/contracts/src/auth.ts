import { z } from "zod";
import { EntitlementCodeSchema, OutletGeofenceSchema } from "./admin.js";
import { TampilokaRoleSchema } from "./identity.js";

export const TampilokaJwtClaimsSchema = z.object({
  sub: z.string().min(1),
  email: z.string().email().optional(),
  name: z.string().optional(),
  sid: z.string().optional(),
  iss: z.string().optional(),
  aud: z.union([z.string(), z.array(z.string())]).optional(),
  exp: z.number().finite(),
  iat: z.number().finite().optional(),
});
export type TampilokaJwtClaims = z.infer<typeof TampilokaJwtClaimsSchema>;

export const OAuthTokenResponseSchema = z.object({
  access_token: z.string().min(1),
  token_type: z.string().min(1).default("Bearer"),
  expires_in: z.number().finite().nonnegative().optional(),
  refresh_token: z.string().min(1).optional(),
  id_token: z.string().min(1).optional(),
  scope: z.string().optional(),
});
export type OAuthTokenResponse = z.infer<typeof OAuthTokenResponseSchema>;

export const AccessIntrospectRequestSchema = z.object({
  userId: z.string().min(1),
  organizationId: z.string().min(1),
  outletId: z.string().nullable().optional(),
  serviceInstanceId: z.string().nullable().optional(),
  allowedRoles: z.array(TampilokaRoleSchema).optional(),
  requiredPermission: z.string().optional(),
});
export type AccessIntrospectRequest = z.infer<
  typeof AccessIntrospectRequestSchema
>;

export const AccessIntrospectResponseSchema = z.object({
  active: z.boolean(),
  role: TampilokaRoleSchema.nullable(),
  permissions: z.array(z.string()),
  reason: z.string().optional(),
  entitlements: z.array(EntitlementCodeSchema).optional(),
  geofence: OutletGeofenceSchema.nullable().optional(),
});
export type AccessIntrospectResponse = z.infer<
  typeof AccessIntrospectResponseSchema
>;
