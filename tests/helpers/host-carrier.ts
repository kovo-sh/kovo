/**
 * Host carrier text (request line, recorded header block, raw request body bytes) exactly as `HostFactLog` builds it.
 * Hand-built receipt transcripts stamp it so kernel request-key binding (`exactReadKey`) can recover request bodies;
 * production facts always carry it.
 */
interface CarrierStep {
  readonly method: string
  readonly route?: string
  readonly pathAndQuery?: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}

export function withHostCarrier<E extends { readonly step: CarrierStep }>(
  entry: E,
): E & { carrierText: string } {
  const { method, pathAndQuery, route, requestJson, requestHeaders } = entry.step
  const parts = [`${method.toUpperCase()} ${pathAndQuery ?? route ?? '/'}`]
  if (requestHeaders && Object.keys(requestHeaders).length > 0)
    parts.push(JSON.stringify(requestHeaders))
  if (requestJson !== undefined) parts.push(JSON.stringify(requestJson))
  return { ...entry, carrierText: parts.join('\n') }
}
