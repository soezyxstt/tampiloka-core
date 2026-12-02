import { z } from "zod";

export const ServiceTypeSchema = z.enum([
  "cafe",
  "commerce",
  "operations",
  "booking",
  "school",
  "temura",
  "landing",
]);
export type ServiceType = z.infer<typeof ServiceTypeSchema>;

export const TampilokaRoleSchema = z.enum([
  "owner",
  "admin",
  "manager",
  "cashier",
  "kitchen",
  "staff",
  "viewer",
]);
export type TampilokaRole = z.infer<typeof TampilokaRoleSchema>;

export const EntityStatusSchema = z.enum(["active", "suspended", "archived"]);
export type EntityStatus = z.infer<typeof EntityStatusSchema>;

export const UserSummarySchema = z.object({
  id: z.string().min(1),
  email: z.string().email(),
  name: z.string().min(1),
  image: z.string().url().nullable().optional(),
  emailVerified: z.boolean(),
});
export type UserSummary = z.infer<typeof UserSummarySchema>;

export const OrganizationSchema = z.object({
  id: z.string().min(1),
  slug: z.string().min(1),
  name: z.string().min(1),
  logoUrl: z.string().url().nullable().optional(),
  status: EntityStatusSchema.default("active"),
  createdAt: z.string(),
});
export type Organization = z.infer<typeof OrganizationSchema>;

export const OutletSchema = z.object({
  id: z.string().min(1),
  organizationId: z.string().min(1),
  slug: z.string().min(1),
  name: z.string().min(1),
  timezone: z.string().default("Asia/Jakarta"),
  status: EntityStatusSchema.default("active"),
});
export type Outlet = z.infer<typeof OutletSchema>;

export const ServiceInstanceSchema = z.object({
  id: z.string().min(1),
  organizationId: z.string().min(1),
  serviceType: ServiceTypeSchema,
  label: z.string().min(1),
  baseUrl: z.string().url(),
  status: EntityStatusSchema.default("active"),
  metadata: z.record(z.unknown()).default({}),
});
export type ServiceInstance = z.infer<typeof ServiceInstanceSchema>;

export const RoleAssignmentSchema = z.object({
  id: z.string().min(1),
  userId: z.string().min(1),
  organizationId: z.string().min(1),
  outletId: z.string().nullable().default(null),
  serviceInstanceId: z.string().nullable().default(null),
  role: TampilokaRoleSchema,
  permissions: z.array(z.string()).default([]),
  revokedAt: z.string().nullable().default(null),
});
export type RoleAssignment = z.infer<typeof RoleAssignmentSchema>;

export const SubscriptionSchema = z.object({
  id: z.string().min(1),
  organizationId: z.string().min(1),
  planCode: z.string().min(1),
  status: z.enum(["trialing", "active", "past_due", "canceled"]),
  currentPeriodEnd: z.string().nullable().optional(),
});
export type Subscription = z.infer<typeof SubscriptionSchema>;

export const CreateOrganizationInputSchema = z.object({
  name: z.string().min(2).max(100),
  slug: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/),
  logoUrl: z.string().url().nullable().optional(),
});

export const CreateOutletInputSchema = z.object({
  name: z.string().min(2).max(100),
  slug: z
    .string()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/),
  timezone: z.string().min(2).default("Asia/Jakarta"),
});

export const CreateServiceInstanceInputSchema = z.object({
  serviceType: ServiceTypeSchema.exclude(["landing"]),
  label: z.string().min(2).max(100),
  baseUrl: z.string().url(),
  metadata: z.record(z.unknown()).optional(),
});

export const CreateRoleAssignmentInputSchema = z.object({
  userId: z.string().min(1),
  outletId: z.string().min(1).nullable().optional(),
  serviceInstanceId: z.string().min(1).nullable().optional(),
  role: TampilokaRoleSchema,
  permissions: z.array(z.string()).optional(),
});

export const CreateInvitationInputSchema = z.object({
  email: z.string().email(),
  outletId: z.string().min(1).nullable().optional(),
  serviceInstanceId: z.string().min(1).nullable().optional(),
  role: TampilokaRoleSchema,
  expiresInHours: z.number().int().min(1).max(24 * 30).default(72),
});
