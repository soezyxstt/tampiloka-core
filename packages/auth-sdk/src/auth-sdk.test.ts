import { describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  buildAuthorizeUrl,
  createTampilokaVerifier,
  extractBearerToken,
  generateCodeChallenge,
  generateCodeVerifier,
} from "./index.js";

describe("@tampiloka/auth-sdk", () => {
  it("generates PKCE verifier/challenge and builds authorize URL", async () => {
    const verifier = generateCodeVerifier();
    const challenge = await generateCodeChallenge(verifier);
    expect(verifier.length).toBeGreaterThanOrEqual(40);
    expect(challenge).not.toBe(verifier);

    const url = new URL(
      buildAuthorizeUrl({
        identityBaseUrl: "https://auth.tampiloka.site",
        clientId: "tampiloka-app",
        redirectUri: "tampiloka://auth/callback",
        codeChallenge: challenge,
        state: "state-123",
        resource: "https://auth.tampiloka.site",
      }),
    );
    expect(url.pathname).toBe("/api/auth/oauth2/authorize");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("resource")).toBe("https://auth.tampiloka.site");
    expect(url.searchParams.get("redirect_uri")).toBe(
      "tampiloka://auth/callback",
    );
  });

  it("verifies JWT signature against JWKS and enforces introspection", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const jwk = await exportJWK(publicKey);
    jwk.kid = "key-1";
    jwk.alg = "EdDSA";

    const token = await new SignJWT({
      email: "budi@gulapadi.test",
      name: "Budi",
    })
      .setProtectedHeader({ alg: "EdDSA", kid: "key-1" })
      .setSubject("usr_budi")
      .setIssuer("https://auth.tampiloka.site")
      .setAudience("tampiloka-cafe")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    let revoked = false;
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify(
          revoked
            ? {
                active: false,
                role: null,
                permissions: [],
                reason: "no_active_assignment",
              }
            : { active: true, role: "cashier", permissions: ["pos:checkout"] },
        ),
        { status: 200, headers: { "content-type": "application/json" } },
      );

    const verifier = createTampilokaVerifier({
      issuer: "https://auth.tampiloka.site",
      audience: "tampiloka-cafe",
      localJwks: { keys: [jwk] },
      fetchImpl: mockFetch,
    });

    const req = new Request("https://gulapadi.tampiloka.site/api/pos", {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(extractBearerToken(req.headers)).toBe(token);

    const okRes = await verifier.verifyRequestAccess(req, {
      organizationId: "org_gp",
      outletId: "out_garut",
      allowedRoles: ["cashier", "owner"],
    });
    expect(okRes.ok).toBe(true);

    revoked = true;
    const deniedRes = await verifier.verifyRequestAccess(req, {
      organizationId: "org_gp",
      outletId: "out_garut",
      allowedRoles: ["cashier", "owner"],
    });
    expect(deniedRes.ok).toBe(false);
    if (!deniedRes.ok) {
      expect(deniedRes.status).toBe(403);
    }
  });
});
