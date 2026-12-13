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
const maxBase64Chars = Math.ceil(FEEDBACK_SCREENSHOT_MAX_BYTES / 3) * 4;
// Allow modest ASCII whitespace (e.g. MIME 76-char line wrapping) without unbounded input.
const maxBase64InputLength = Math.ceil(maxBase64Chars * 1.15);

const BASE64_DECODE_TABLE = new Int8Array(128).fill(-1);
{
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  for (let i = 0; i < alphabet.length; i += 1) {
    BASE64_DECODE_TABLE[alphabet.charCodeAt(i)] = i;
  }
}

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const PNG_IHDR = [0x49, 0x48, 0x44, 0x52] as const;

function isAsciiWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

/**
 * Single-pass, runtime-portable Base64 decoder that tolerates ASCII whitespace,
 * rejects invalid characters/padding, and bounds output to `maxBytes`.
 */
function decodeBase64Bounded(input: string, maxBytes: number): Uint8Array | null {
  let validCount = 0;
  let paddingCount = 0;
  let sawPadding = false;

  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (isAsciiWhitespace(code)) continue;
    if (code === 0x3d /* '=' */) {
      sawPadding = true;
      paddingCount += 1;
      if (paddingCount > 2) return null;
      validCount += 1;
      continue;
    }
    if (sawPadding || code >= 128 || BASE64_DECODE_TABLE[code] === -1) {
      return null;
    }
    validCount += 1;
  }

  if (validCount < 16 || validCount % 4 !== 0) return null;
  const outputLength = (validCount / 4) * 3 - paddingCount;
  if (outputLength <= 0 || outputLength > maxBytes) return null;

  const bytes = new Uint8Array(outputLength);
  let outIndex = 0;
  let quartet = 0;
  let qCount = 0;
  let qPad = 0;

  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (isAsciiWhitespace(code)) continue;

    if (code === 0x3d) {
      quartet = quartet << 6;
      qPad += 1;
    } else {
      quartet = (quartet << 6) | BASE64_DECODE_TABLE[code]!;
    }
    qCount += 1;

    if (qCount === 4) {
      // Reject non-zero trailing pad bits (non-canonical base64).
      if (qPad === 1 && ((quartet >> 6) & 0x3) !== 0) return null;
      if (qPad === 2 && ((quartet >> 12) & 0xf) !== 0) return null;

      bytes[outIndex++] = (quartet >> 16) & 0xff;
      if (qPad < 2) bytes[outIndex++] = (quartet >> 8) & 0xff;
      if (qPad < 1) bytes[outIndex++] = quartet & 0xff;

      quartet = 0;
      qCount = 0;
      qPad = 0;
    }
  }

  return bytes;
}

function hasValidImageMagicBytes(
  mimeType: "image/png" | "image/jpeg",
  bytes: Uint8Array,
): boolean {
  if (mimeType === "image/png") {
    if (bytes.length < 16) return false;
    for (let i = 0; i < PNG_SIGNATURE.length; i += 1) {
      if (bytes[i] !== PNG_SIGNATURE[i]) return false;
    }
    for (let i = 0; i < PNG_IHDR.length; i += 1) {
      if (bytes[12 + i] !== PNG_IHDR[i]) return false;
    }
    return true;
  }

  return (
    bytes.length >= 5 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff &&
    bytes[bytes.length - 2] === 0xff &&
    bytes[bytes.length - 1] === 0xd9
  );
}

const FeedbackScreenshotSchema = z.object({
  mimeType: z.enum(["image/png", "image/jpeg"]),
  dataBase64: z
    .string()
    .min(16)
    .max(maxBase64InputLength)
    .transform((value) => value.replace(/[\t\n\r ]+/g, "")),
}).superRefine(({ mimeType, dataBase64 }, context) => {
  const bytes = decodeBase64Bounded(dataBase64, FEEDBACK_SCREENSHOT_MAX_BYTES);
  if (bytes && hasValidImageMagicBytes(mimeType, bytes)) return;
  context.addIssue({
    code: z.ZodIssueCode.custom,
    path: ["dataBase64"],
    message: "Invalid or oversized screenshot",
  });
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
