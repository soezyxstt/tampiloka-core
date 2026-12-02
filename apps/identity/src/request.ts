export async function readInput(request: Request): Promise<unknown> {
  return request.json().catch(() => undefined);
}

export function isTrustedWriteOrigin(request: Request, trustedOrigins: readonly string[]) {
  const origin = request.headers.get("origin");
  return !!origin && (origin === new URL(request.url).origin || trustedOrigins.includes(origin));
}
