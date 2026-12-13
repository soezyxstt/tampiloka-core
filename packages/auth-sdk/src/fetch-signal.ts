export const DEFAULT_FETCH_TIMEOUT_MS = 5_000;

export function composeFetchSignal(
  signal?: AbortSignal,
  timeoutMs: number = DEFAULT_FETCH_TIMEOUT_MS,
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  if (!signal) {
    return timeoutSignal;
  }
  return AbortSignal.any([signal, timeoutSignal]);
}
