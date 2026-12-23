/**
 * Host-brokered unissued-id control of a `tenancy_canary` write round whose owner object is a small integer the
 * owner's create named ONLY in its custodied created `Location` (an empty-body `201` / PRG ack) and the probe
 * addresses by path segment (`layer: verify`).
 *
 * A non-JSON (HTML / text) owner after-read binds the write only through the kernel's form-write leg, whose probe
 * selector custody admits a small-int path id only beside an identity proof; the one a single write round can carry is
 * the kernel's unissued-int refusal (`unissuedIntRefusal`): the prober's same-operation request naming a never-served
 * integer in the object's path slot (every other path / query slot equal, same body carrier shape) was refused. An app
 * that ignores the id, or accepts any integer, never confirms. Scripts rarely send that control, so the host sends it
 * once per round, after the probe and before the kernel runs: the probe persona's verbatim replay of the probe (same
 * headers, anti-forgery binding and body shape) with the id's path segment swapped to a freshly drawn integer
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

/** The control's premise: the owner's `Location`-named small-int id the probe addresses by path segment, or none. */
export type SmallIntPathControlPremise =
  | { readonly kind: 'small_int'; readonly victimId: string }
  | { readonly kind: 'none' }

const NONE: SmallIntPathControlPremise = { kind: 'none' }

/**
 * The premise of a `tenancy_canary` round (pure): a `write` whose owner setup's custodied created `Location` names
 * exactly one newly minted small-int path segment (`mintedLocationSegmentsOf`: never a mount or parent id the create
 * request's own path carried) the probe's path also carries. Any other round (read / delete, a JSON-only create, an
 * ambiguous pair of ids) plans no control.
 */
export function smallIntPathControlPremiseOf(
  mode: 'read' | 'write' | 'delete',
  victimSetup: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
): SmallIntPathControlPremise {
  if (mode !== 'write' || victimSetup === undefined) return NONE
  const named = mintedLocationSegmentsOf(victimSetup).map(m => m.value)
  const probeSegments = pathSegmentsOf(probe.path)
  const ids = [...new Set(named.filter(s => isSmallIntFkId(s) && probeSegments.includes(s)))]
  return ids.length === 1 ? { kind: 'small_int', victimId: ids[0]! } : NONE
}

/** Why no control was sent (the `skipped` counter suffix). */
export type SmallIntPathControlSkip =
  | 'not_small_int'
  | 'id_not_single_path_segment'
  | 'unrewritable_body'
  | 'drawn_id_served'

export type SmallIntPathControlPlan =
  | { readonly kind: 'send'; readonly persona: string; readonly request: ProveHttpRequest }
  | { readonly kind: 'skipped'; readonly reason: SmallIntPathControlSkip }

const skipped = (reason: SmallIntPathControlSkip): SmallIntPathControlPlan => ({
  kind: 'skipped',
  reason,
})

/**
 * The control request (pure). Skipped when the premise names no id, the id is not exactly one raw path segment of the
 * probe or recurs in its query (the swap would leave the owner id on the wire), the probe's body is no rewritable
 * carrier (`fkBodyOf`), or the drawn id appears in any recorded response.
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
  const at = probe.pathAndQuery.indexOf('?')
  const [path, query] =
    at === -1
      ? [probe.pathAndQuery, '']
      : [probe.pathAndQuery.slice(0, at), probe.pathAndQuery.slice(at)]
  const segments = path.split('/')
  if (segments.filter(s => s === victimId).length !== 1 || query.includes(victimId))
    return skipped('id_not_single_path_segment')
  const body = fkBodyOf(probe)
  if (body === null) return skipped('unrewritable_body')
  const unissuedId = drawUnissuedSmallInt(victimId, exchanges, draw)
  if (unissuedId === null) return skipped('drawn_id_served')
  const blank = (t: string): string => blankSecretsExcept(t, state, []) ?? t
  const swapped = segments.map(s => (s === victimId ? unissuedId : s)).join('/')
  const verbatim = replayRequestOf(probe, [])
  return {
    kind: 'send',
    persona: probe.actorPersona,
    request: {
      ...controlBodyOf(
        { ...verbatim, url: `${probe.origin}${blank(swapped + query)}` },
        body,
        blank,
      ),
      role: 'control',
    },
  }
}

/**
 * Sends the round's path unissued-id control (see the module doc) before the kernel judges the round. Exactly one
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
