import { describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  buildAuthorizeUrl,
  createTampilokaVerifier,
  exchangeAuthorizationCode,
  extractBearerToken,
  generateCodeChallenge,
  generateCodeVerifier,
  generateOAuthState,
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
      issuer: "https://auth.tampiloka.site/",
      audience: "tampiloka-cafe",
      localJwks: { keys: [jwk] },
      introspectionCacheTtlMs: 0,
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

  it("caches active introspections, deduplicates in-flight calls, and fails closed with 503", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const jwk = await exportJWK(publicKey);
    jwk.kid = "key-cache";
    jwk.alg = "EdDSA";

    const token = await new SignJWT({ email: "budi@gulapadi.test" })
      .setProtectedHeader({ alg: "EdDSA", kid: "key-cache" })
      .setSubject("usr_budi")
      .setIssuer("https://auth.tampiloka.site")
      .setAudience("tampiloka-cafe")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    let fetchCount = 0;
    let shouldFail = false;
    const mockFetch: typeof fetch = async (_input, init) => {
      fetchCount += 1;
      expect(init?.signal).toBeDefined();
      if (shouldFail) {
        throw new Error("network down");
      }
      await new Promise((resolve) => setTimeout(resolve, 15));
      return new Response(
        JSON.stringify({ active: true, role: "cashier", permissions: [] }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const verifier = createTampilokaVerifier({
      issuer: "https://auth.tampiloka.site///",
      audience: "tampiloka-cafe",
      localJwks: { keys: [jwk] },
      introspectionCacheTtlMs: 10_000,
      fetchImpl: mockFetch,
    });

    const req = new Request("https://gulapadi.tampiloka.site/api/pos", {
      headers: { authorization: `Bearer ${token}` },
    });

    // Two concurrent identical requests should coalesce to a single fetch.
    const [r1, r2] = await Promise.all([
      verifier.verifyRequestAccess(req, { organizationId: "org_gp" }),
      verifier.verifyRequestAccess(req, { organizationId: "org_gp" }),
    ]);
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    expect(fetchCount).toBe(1);

    // Subsequent call within TTL hits cache.
    const r3 = await verifier.verifyRequestAccess(req, { organizationId: "org_gp" });
    expect(r3.ok).toBe(true);
    expect(fetchCount).toBe(1);

    // Uncached scope with introspection failure returns fail-closed 503 instead of throwing.
    shouldFail = true;
    const r4 = await verifier.verifyRequestAccess(req, { organizationId: "org_other" });
    expect(r4).toEqual({
      ok: false,
      status: 503,
      error: "INTROSPECTION_UNAVAILABLE",
    });
  });

  it("rejects JWTs without exp, duck-types headers, and validates PKCE/token payloads", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const jwk = await exportJWK(publicKey);
    jwk.kid = "key-no-exp";
    jwk.alg = "EdDSA";

    const noExpToken = await new SignJWT({ email: "budi@gulapadi.test" })
      .setProtectedHeader({ alg: "EdDSA", kid: "key-no-exp" })
      .setSubject("usr_budi")
      .setIssuer("https://auth.tampiloka.site")
      .setAudience("tampiloka-cafe")
      .setIssuedAt()
      .sign(privateKey);

    const verifier = createTampilokaVerifier({
      issuer: "https://auth.tampiloka.site",
      audience: "tampiloka-cafe",
      localJwks: { keys: [jwk] },
    });

    await expect(verifier.verifyAccessToken(noExpToken)).rejects.toThrow();

    // Duck-typed cross-realm headers object
    const fakeHeaders = {
      get(name: string) {
        return name.toLowerCase() === "authorization" ? "Bearer abc.def.ghi" : null;
      },
    };
    expect(extractBearerToken(fakeHeaders)).toBe("abc.def.ghi");

    // PKCE bounds & OAuth state
    expect(() => generateCodeVerifier(16)).toThrow(RangeError);
    expect(() => generateCodeVerifier(97)).toThrow(RangeError);
    expect(generateOAuthState().length).toBe(32);

    // Token exchange validates Zod schema
    await expect(
      exchangeAuthorizationCode({
        identityBaseUrl: "https://auth.tampiloka.site",
        clientId: "app",
        code: "code",
        redirectUri: "tampiloka://callback",
        codeVerifier: generateCodeVerifier(),
        fetchImpl: async () =>
          new Response(JSON.stringify({ token_type: "Bearer" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      }),
    ).rejects.toThrow();
  });
});
