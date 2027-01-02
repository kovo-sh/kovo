/**
 * DJ-AFL S3b live-egress raw `Cookie` custody (`layer: engine`, host-only): folds the broker's scoped raw outbound
 * `Cookie` capture (`BrokerHttpRequest.rawCookieCustody` -> `onRawResponse.requestCookie`) into the run fact log's
 * request header plane ONLY. The kernel's anti-abuse cookie ablation (`carrierAblated`) reads that plane; every other
 * surface (the script response, SQLite exchange recorder, wire catalog, worker view, the projected broker result) keeps
 * the broker's scrubbed `Cookie`. The hop's broker fields come from `broker-host-cookie-custody.ts`.
 */

/**
 * The fact log's request header bag: `base` with its `cookie` set to the broker's raw outbound `Cookie` when the hop
 * opted in and the broker captured one (`null`: no `Cookie` was sent, so none is recorded). Without the opt-in or a
 * capture, `base` is returned untouched (the broker-scrubbed plane).
 */
export function factRequestHeadersWithRawCookie(
  base: Record<string, string>,
  rawRequestCookie: string | null | undefined,
  optIn: boolean,
): Record<string, string> {
  if (!optIn || rawRequestCookie === undefined) return base
  const out = Object.fromEntries(Object.entries(base).filter(([k]) => k.toLowerCase() !== 'cookie'))
  return rawRequestCookie === null ? out : { ...out, cookie: rawRequestCookie }
}
