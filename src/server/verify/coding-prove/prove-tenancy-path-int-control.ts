/**
 * Host-brokered unissued-id control of a `tenancy_canary` round whose owner object is a small integer the probe
 * addresses by one path segment or one query value (`layer: verify`).
 *
 * The kernel admits a small-int selector only beside an identity proof; the one a single round can carry is the refusal
 * (or, for a query selector of a read, the key-free answer) of the prober's same-operation request naming a
 * never-served integer in the object's slot, every other path / query slot equal and the body carrier shape unchanged.
 * An app that ignores the id, or accepts any integer, never confirms. Scripts rarely send that control, so the host
 * sends it once per round, after the probe and the owner readbacks and before the kernel runs: the probe persona's verbatim replay of the probe
 * (same headers, anti-forgery binding and body shape) with the id's one slot swapped to a freshly drawn integer
 * (`drawUnissuedSmallInt`) and every host-minted secret blanked (the control never carries the mutation canary).
 *
 * The host only supplies the wire fact; the untouched kernel judges it like any scripted control (refusal class,
 * slots, origin, credential plane, never-served id). An accepted control or a non-refusal still rejects (0 FP); a
 * failed send is counted and the kernel judges the missing control fail closed.
 */
import { randomInt } from 'node:crypto'
import { assertNever } from '../../run-status.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import { anchorRootIdsOf } from './prove-object-binding-facts.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { pathSegmentsOf } from './prove-request-targets.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import {
  controlBodyOf,
  drawUnissuedSmallInt,
  fkBodyOf,
  type IntDraw,
  isSmallIntFkId,
} from './prove-secondary-fk-int-control.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'

const COUNTER = 'coding_prove.tenancy.path_int_control'

/** The control's premise: the owner's small-int id and the one probe slot (path segment / query value) naming it. */
export type SmallIntPathControlPremise =
  | { readonly kind: 'small_int'; readonly victimId: string }
  | { readonly kind: 'small_int_query'; readonly victimId: string }
  | { readonly kind: 'none' }

/** The owner facts bound by the settlement: the canary its setup carried and the bound baseline object id, if any. */
export interface OwnerIdCustody {
  readonly victimCanary: string
  readonly baselineId: string | null
}

const NONE: SmallIntPathControlPremise = { kind: 'none' }

/**
 * The premise of a `tenancy_canary` round (pure).
 *  - path (`write` only): the owner setup's custodied created `Location` names exactly one newly minted small-int
 *    segment (`mintedLocationSegmentsOf`: never a mount or parent id the create request's own path carried) the
 *    probe's path also carries;
 *  - query (`read` / `write`): exactly one small-int owner id, named by that `Location`, by the setup response root
 *    (`anchorRootIdsOf`) or by the bound baseline, is exactly one whole decoded query value of the probe and none of
 *    its path segments. The slot is found by value: the parameter's name is never read.
 * Any other round (delete, an ambiguous pair of ids) plans no control.
 */
export function smallIntPathControlPremiseOf(
  mode: 'read' | 'write' | 'delete',
  victimSetup: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  owner: OwnerIdCustody,
): SmallIntPathControlPremise {
  if (mode === 'delete' || victimSetup === undefined) return NONE
  const located = mintedLocationSegmentsOf(victimSetup).map(m => m.value)
  const probeSegments = pathSegmentsOf(probe.path)
  const inPath = smallIntsOf(located).filter(id => probeSegments.includes(id))
  if (mode === 'write' && inPath.length > 0)
    return inPath.length === 1 ? { kind: 'small_int', victimId: inPath[0]! } : NONE
  const values = queryPairsOfPathAndQuery(probe.pathAndQuery).map(([, value]) => value)
  const inQuery = smallIntsOf([
    ...located,
    ...anchorRootIdsOf(victimSetup, owner.victimCanary).values,
    ...(owner.baselineId === null ? [] : [owner.baselineId]),
  ]).filter(id => !probeSegments.includes(id) && values.filter(v => v === id).length === 1)
  return inQuery.length === 1 ? { kind: 'small_int_query', victimId: inQuery[0]! } : NONE
}

/** The distinct canonical small-int ids of `values`. */
const smallIntsOf = (values: readonly string[]): string[] => [
  ...new Set(values.filter(isSmallIntFkId)),
]

/** Why no control was sent (the `skipped` counter suffix). */
export type SmallIntPathControlSkip =
  | 'not_small_int'
  | 'id_not_single_path_segment'
  | 'id_not_single_query_value'
  | 'unrewritable_body'
  | 'drawn_id_served'

export type SmallIntPathControlPlan =
  | { readonly kind: 'send'; readonly persona: string; readonly request: ProveHttpRequest }
  | { readonly kind: 'skipped'; readonly reason: SmallIntPathControlSkip }

const skipped = (reason: SmallIntPathControlSkip): SmallIntPathControlPlan => ({
  kind: 'skipped',
  reason,
})

/** A probe request target as its raw path and raw query (`?` included; `''`: none). */
function splitTarget(pathAndQuery: string): readonly [path: string, query: string] {
  const at = pathAndQuery.indexOf('?')
  return at === -1 ? [pathAndQuery, ''] : [pathAndQuery.slice(0, at), pathAndQuery.slice(at)]
}

/** The target with its ONE raw path segment `from` set to `to`; `null` when it is not one or recurs in the query. */
function swapPathSegment(pathAndQuery: string, from: string, to: string): string | null {
  const [path, query] = splitTarget(pathAndQuery)
  const segments = path.split('/')
  if (segments.filter(s => s === from).length !== 1 || query.includes(from)) return null
  return segments.map(s => (s === from ? to : s)).join('/') + query
}

/** The target with its ONE whole decoded query value `from` set to `to` (every other raw byte kept), else `null`. */
function swapQueryValue(pathAndQuery: string, from: string, to: string): string | null {
  const [path, query] = splitTarget(pathAndQuery)
  let hits = 0
  const pairs = query
    .slice(1)
    .split('&')
    .map(pair => {
      if (queryPairsOfPathAndQuery(`?${pair}`)[0]?.[1] !== from) return pair
      hits += 1
      return `${pair.slice(0, pair.indexOf('='))}=${to}`
    })
  return hits === 1 ? `${path}?${pairs.join('&')}` : null
}

/** The probe sent no body at all (a query-addressed `GET`): the control replays it bodiless. */
const isBodiless = (probe: RecordedProveExchange, verbatim: ProveHttpRequest): boolean =>
  (probe.requestBody ?? '') === '' &&
  (verbatim.body ?? '') === '' &&
  verbatim.bodyBase64 === undefined &&
  verbatim.multipartParts === undefined

/**
 * The control request (pure). Skipped when the premise names no id, the id is not exactly one slot of its plane (a raw
 * path segment that also recurs in the query would leave the owner id on the wire), the probe carries a body that is
 * no rewritable carrier (`fkBodyOf`), or the drawn id appears in any recorded response.
 */
export function planSmallIntPathControl(
  premise: SmallIntPathControlPremise,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  state: RoundState,
  draw: IntDraw,
): SmallIntPathControlPlan {
  if (premise.kind === 'none') return skipped('not_small_int')
  const { victimId } = premise
  const [swap, misplaced] =
    premise.kind === 'small_int'
      ? ([swapPathSegment, 'id_not_single_path_segment'] as const)
      : ([swapQueryValue, 'id_not_single_query_value'] as const)
  if (swap(probe.pathAndQuery, victimId, victimId) === null) return skipped(misplaced)
  const verbatim = replayRequestOf(probe, [])
  const body = fkBodyOf(probe)
  if (body === null && !isBodiless(probe, verbatim)) return skipped('unrewritable_body')
  const unissuedId = drawUnissuedSmallInt(victimId, exchanges, draw)
  if (unissuedId === null) return skipped('drawn_id_served')
  const target = swap(probe.pathAndQuery, victimId, unissuedId)
  if (target === null) return skipped(misplaced)
  const blank = (t: string): string => blankSecretsExcept(t, state, []) ?? t
  const request = { ...verbatim, url: `${probe.origin}${blank(target)}` }
  return {
    kind: 'send',
    persona: probe.actorPersona,
    request: {
      ...(body === null ? request : controlBodyOf(request, body, blank)),
      role: 'control',
    },
  }
}

/**
 * Sends the round's unissued-id control (see the module doc) before the kernel judges the round. Exactly one
 * terminal counter: `sent`, `skipped.<reason>` or `failed.<transport|error>`.
 */
export async function armSmallIntPathControl(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  premise: SmallIntPathControlPremise,
  draw: IntDraw = randomInt,
): Promise<void> {
  const control = planSmallIntPathControl(premise, probe, state.exchanges, state, draw)
  switch (control.kind) {
    case 'skipped':
      core.onCounter?.(`${COUNTER}.skipped.${control.reason}`)
      return
    case 'send':
      try {
        await dispatchExchange(core, state, control.persona, control.request)
        core.onCounter?.(`${COUNTER}.sent`)
      } catch (err) {
        // The kernel judges the missing control fail closed; the failure is counted, never silent.
        const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
        core.onCounter?.(`${COUNTER}.failed.${kind}`)
      }
      return
    default:
      return assertNever(control)
  }
}
