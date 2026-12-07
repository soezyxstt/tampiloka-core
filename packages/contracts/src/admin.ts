import { z } from "zod";

export const InternalAdminCapabilitySchema = z.enum([
  "directory",
  "staff",
  "entitlements",
  "feedback",
  "forms",
]);
export type InternalAdminCapability = z.infer<typeof InternalAdminCapabilitySchema>;

/**
 * Response of `GET /v1/admin/me` on the Identity service: the authenticated
 * operator and their active internal-admin capabilities. The endpoint
 * rejects unauthenticated callers (401) and authenticated users without any
 * active `internal_admin_grants` row or with an unverified email (403), so a
 * 200 proves the caller is an operator. Any non-empty capability list —
 * including a web-admin-only `forms` grant — is sufficient for the
 * tampiloka.site web-admin shell and its internal docs; the specific
 * capability still gates each feature route server-side.
 */
export const InternalAdminMeSchema = z.object({
  user: z.object({
    id: z.string().min(1),
    email: z.string().email(),
    name: z.string(),
    emailVerified: z.boolean(),
  }),
  capabilities: z.array(InternalAdminCapabilitySchema),
});
export type InternalAdminMe = z.infer<typeof InternalAdminMeSchema>;

export const OutletGeofenceSchema = z.object({
  latitude: z.number().finite().min(-90).max(90),
  longitude: z.number().finite().min(-180).max(180),
  radiusMeters: z.number().int().min(1).max(10_000),
});
export type OutletGeofence = z.infer<typeof OutletGeofenceSchema>;

export const EntitlementCodeSchema = z.enum(["selfie-attendance"]);
export type EntitlementCode = z.infer<typeof EntitlementCodeSchema>;

export const FEEDBACK_SCREENSHOT_MAX_BYTES = 256 * 1024;
const maxBase64Length = Math.ceil(FEEDBACK_SCREENSHOT_MAX_BYTES / 3) * 4;
const pngSignature = "\x89PNG\r\n\x1a\n";

const FeedbackScreenshotSchema = z.object({
  mimeType: z.enum(["image/png", "image/jpeg"]),
  dataBase64: z.string().min(16).max(maxBase64Length).regex(/^[A-Za-z0-9+/]+={0,2}$/),
}).superRefine(({ mimeType, dataBase64 }, context) => {
  try {
    const raw = atob(dataBase64);
    const hasImageSignature = mimeType === "image/png"
      ? raw.startsWith(pngSignature) && raw.slice(12, 16) === "IHDR"
      : raw.startsWith("\xff\xd8\xff") && raw.endsWith("\xff\xd9");
    if (raw.length <= FEEDBACK_SCREENSHOT_MAX_BYTES && btoa(raw) === dataBase64 && hasImageSignature) return;
  } catch {
    // Invalid Base64 is reported as an input error.
  }
  context.addIssue({ code: z.ZodIssueCode.custom, path: ["dataBase64"], message: "Invalid or oversized screenshot" });
});

export const FeedbackDeviceSchema = z.object({
  os: z.string().trim().min(1).max(64),
  osVersion: z.string().trim().min(1).max(64).optional(),
  model: z.string().trim().min(1).max(100).optional(),
});

export const WorkspaceFeedbackInputSchema = z.object({
  source: z.enum(["web", "mobile", "desktop"]),
  message: z.string().trim().min(1).max(2_000),
  appVersion: z.string().trim().min(1).max(64).optional(),
  device: FeedbackDeviceSchema.optional(),
  screenshot: FeedbackScreenshotSchema.optional(),
});
export type WorkspaceFeedbackInput = z.infer<typeof WorkspaceFeedbackInputSchema>;
