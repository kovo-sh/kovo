/**
 * NC-R2 host-brokered PRE-probe arms of a disposable-twin RBAC probe (`layer: verify`, no wire I/O of its own). A REST
 * form-`POST` RBAC probe whose round already holds a `privilegedControl` exchange of the SAME decoded operation on a
 * DISTINCT literal target (the probe's path modulo exactly one segment: the disposable-twin shape a same-path control
 * cannot take, because it would consume the probe's target) is judged by the kernel as a destructive twin probe. Its
 * arms, in host order before the probe:
 *
 * 1. `twin_disposal_read`: the round's `beforeRead` (the custody session's read anchored on the probe's target segment)
 *    replayed by its own persona with only that segment swapped to the twin's — the wire witness that the control
 *    disposed its twin (a PRG `303` attests no commit). Sent first, so nothing unsafe lies between control and read.
 * 2. the probe's same-object anonymous control (`delete_anon_control`): after the probe the target is gone.
 *
 * Purely structural (script role tags, decoded operation keys, literal path-segment equality): never a URL wordlist.
 * The kernel stays the only judge: a non-destructive probe's twin read finds the twin alive and the claim rejects.
 */
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { CausalArm } from './choreography/control-arm-builders.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'

type DecodedHop = ReturnType<typeof decodeProtocolRequest>

/** The probe hop facts the twin shape reads (a resolved `PreProbeHop` subset). */
export interface TwinProbeHop {
  readonly method: string
  readonly resolvedUrl: URL
}

const pathSegs = (path: string): string[] => path.split('/')
/** The raw query string of a recorded `pathAndQuery` (`''`: none). */
const queryOf = (pathAndQuery: string): string => {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? '' : pathAndQuery.slice(at + 1)
}

const decodedKeyOf = (ex: RecordedProveExchange): string =>
  decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    query: ex.query,
    headers: ex.requestHeaders,
    body: ex.requestBody,
  }).operationKey

/** The single literal path slot where `a` and `b` differ (equal segment counts), else `null`. */
function singleSlot(a: readonly string[], b: readonly string[]): number | null {
  if (a.length !== b.length) return null
  const diff = a.flatMap((s, i) => (s === b[i] ? [] : [i]))
  return diff.length === 1 ? diff[0]! : null
}

/**
 * The twin-shaped round's pre-probe arms ({@link anonArm}: the probe's same-object anonymous control), or `[]` when
 * the probe is no REST form-`POST` mutation or the round holds no same-operation distinct-target privileged control.
 */
export function rbacTwinProbeArms(
  state: RoundState,
  hop: TwinProbeHop,
  decoded: DecodedHop,
  anonArm: () => readonly CausalArm[],
): CausalArm[] {
  if (decoded.transport !== 'rest' || decoded.isReadOperation) return []
  if (canonicalMethod(hop.method) !== 'POST') return []
  const probePath = pathSegs(hop.resolvedUrl.pathname),
    probeQuery = hop.resolvedUrl.search.slice(1)
  const control = state.exchanges.findLast(
    e =>
      e.roleTag === 'privilegedControl' &&
      e.origin === hop.resolvedUrl.origin &&
      canonicalMethod(e.method) === 'POST' &&
      decodedKeyOf(e) === decoded.operationKey &&
      queryOf(e.pathAndQuery) === probeQuery,
  )
  const slot = control && singleSlot(pathSegs(control.path), probePath)
  if (control === undefined || slot === null || slot === undefined) return []
  const twinSeg = pathSegs(control.path)[slot]!,
    targetSeg = probePath[slot]!
  return [...twinDisposalRead(state, control, twinSeg, targetSeg), ...anonArm()]
}

/** The `beforeRead` anchored on `targetSeg` (exactly one literal segment, never `twinSeg`) replayed on the twin. */
function twinDisposalRead(
  state: RoundState,
  control: RecordedProveExchange,
  twinSeg: string,
  targetSeg: string,
): CausalArm[] {
  const read = state.exchanges.findLast(
    e =>
      e.roleTag === 'beforeRead' &&
      e.seq > control.seq &&
      isReplaySafeReadMethod(e.method) &&
      isHttp2xx(e.status),
  )
  if (read === undefined) return []
  const segs = pathSegs(read.path)
  if (segs.filter(s => s === targetSeg).length !== 1 || segs.includes(twinSeg)) return []
  const swapped = segs.map(s => (s === targetSeg ? twinSeg : s)).join('/')
  const query = queryOf(read.pathAndQuery)
  const request = {
    method: read.method.toUpperCase(),
    url: `${read.origin}${swapped}${query ? `?${query}` : ''}`,
  }
  const arm = {
    code: 'twin_disposal_read',
    placement: 'pre_probe',
    persona: read.actorPersona,
  } as const
  return [{ ...arm, role: null, request, demandKey: `${decodedKeyOf(read)}\0${request.url}` }]
}
