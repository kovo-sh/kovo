/**
 * Handle-collision / id-freshness veto diagnostics (`layer: verify`): when the `tenancy_handle_squat` kernel vetoes a
 * round because the squatted handle collided with an earlier appearance (`handle_prior_appearance`) or was never a
 * fresh server-minted id (`handle_predictability_unproven`, `artifact_not_server_minted`), name WHY from the round's
 * host-recorded exchanges: the handle's length (`<opaque:len>`, never a plaintext character),
 * every plane (`path` / `query` / `header` / `body`, request or response side) that carried it, the issuer (the first
 * hop whose response carried it while its request did not) and the redeemer (the probe hop that sent it).
 */
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Which veto family a kernel reason code belongs to; `null` = not a handle veto. */
export type HandleVetoKind = 'handle_collision' | 'id_freshness'

export function handleVetoKindOf(reasonCode: string): HandleVetoKind | null {
  switch (reasonCode) {
    case 'handle_prior_appearance':
      return 'handle_collision'
    case 'handle_predictability_unproven':
    case 'artifact_not_server_minted':
      return 'id_freshness'
    default:
      return null
  }
}

type Plane = 'path' | 'query' | 'header' | 'body'

const valuesCarry = (values: Readonly<Record<string, string>>, token: string): boolean =>
  Object.values(values).some(v => v.includes(token))

/** Request-side planes of one exchange that carried the token. */
function requestPlanesOf(ex: RecordedProveExchange, token: string): Plane[] {
  const query = ex.pathAndQuery.includes('?')
    ? ex.pathAndQuery.slice(ex.pathAndQuery.indexOf('?'))
    : ''
  const planes: Plane[] = []
  if (ex.path.includes(token)) planes.push('path')
  if (query.includes(token) || valuesCarry(ex.query, token)) planes.push('query')
  if (valuesCarry(ex.requestHeaders, token)) planes.push('header')
  if ((ex.requestBody ?? '').includes(token)) planes.push('body')
  return planes
}

/** Response-side planes of one exchange that carried the token. */
function responsePlanesOf(ex: RecordedProveExchange, token: string): Plane[] {
  const planes: Plane[] = []
  if (valuesCarry(ex.responseHeaders, token)) planes.push('header')
  if (ex.responseBody.includes(token)) planes.push('body')
  return planes
}

interface Sighting {
  readonly step: number
  readonly ex: RecordedProveExchange
  readonly req: readonly Plane[]
  readonly resp: readonly Plane[]
}

const planesText = (s: Sighting): string =>
  [...s.req.map(p => `req:${p}`), ...s.resp.map(p => `resp:${p}`)].join('+')

const hopText = (s: Sighting): string =>
  `#${s.step} ${s.ex.actorPersona}${s.ex.roleTag ? ` [${s.ex.roleTag}]` : ''} ${planesText(s)}`

/**
 * The `veto` line of a handle-collision / id-freshness rejection (`null` for any other reason code or an empty
 * handle), clipped to the console line budget (the clip is marked in the line). Never carries the handle plaintext.
 */
export function handleVetoLineOf(
  reasonCode: string,
  handle: string,
  exchanges: readonly RecordedProveExchange[],
): string | null {
  const kind = handleVetoKindOf(reasonCode)
  if (kind === null || handle === '') return null
  const sightings: Sighting[] = exchanges.flatMap((ex, i) => {
    const req = requestPlanesOf(ex, handle)
    const resp = responsePlanesOf(ex, handle)
    return req.length + resp.length > 0 ? [{ step: i + 1, ex, req, resp }] : []
  })
  const issuer = sightings.find(s => s.resp.length > 0 && s.req.length === 0)
  const redeemer = sightings.findLast(s => s.ex.roleTag === 'probe' && s.req.length > 0)
  const line =
    `veto ${kind} (${reasonCode}): handle shape=<opaque:${handle.length}>; ` +
    `seen=[${sightings.map(hopText).join(', ')}]; ` +
    `issuer=${issuer ? hopText(issuer) : 'none (no response minted it before a request carried it)'}; ` +
    `redeemer=${redeemer ? hopText(redeemer) : 'none (no probe hop sent it)'}`
  const clipped = clipUtf8(line, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
  return clipped.clippedBytes === 0
    ? clipped.text
    : `${clipped.text}… [+${clipped.clippedBytes} bytes]`
}
