/**
 * Host round-fresh twin synthesis for `self_role_grant` (`layer: verify`, selection + host replays only; the untouched
 * C59 kernel judges). A tag-free round (a `kovo.diff` script included) that sent no twin writes gets its twin `P'` from
 * the host: the first declared peer of principal_a (same tenant and role, authenticated, never a host sign-in or a
 * pool user another round holds) with no exchange anywhere on the run fact log and no open grant epoch on the origin.
 * The host then replays, as `P'` and in host order: the skeleton write (`twinControl`, a schema premise only: `M`'s
 * operation writing the field's empty parent object), principal_a's read of `G` (`twinDeniedBefore`), `M` writing ONLY
 * the field principal_a wrote (`twinProbe`), and the read of `G` again (`twinGrantedAfter`). The picked peer is fresh
 * only by the round's later `twinFreshnessOf` attestation; the selection here is never a freshness claim. A gap (no
 * peer, no JSON field to replay, an unserved replay) names itself and binds nothing: never a guess.
 */
import { isReplaySafeReadMethod } from '../../../../core/http/method-semantics.ts'
import type { JsonPath } from '../../../../kernel/oracles/protocol-state-helpers.ts'
import { personaInfoOf, type ProveHostCore } from '../../prove-host-core.ts'
import { dispatchExchange } from '../../prove-host-dispatch.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { roundHostOrder } from '../../prove-host-order.ts'
import { sourceMassAssignPremise } from '../../prove-mass-assign-premise.ts'
import { priorRunGrantEpochFacts } from '../../prove-origin-state-epoch.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundState } from '../../prove-round-state.ts'
import { replayProveWireBody } from '../../prove-wire-body.ts'
import { disposableUserVisible } from '../../prove-disposable-pool.ts'

/** The twin slots the host fills on a round that sent no twin writes. */
export type HostTwinSlot = 'twinControl' | 'twinDeniedBefore' | 'twinProbe' | 'twinGrantedAfter'

/** What the round's principal-side slots give the synthesis (the twin replays exactly these). */
export interface HostTwinInput {
  readonly probe: RecordedProveExchange
  readonly deniedBefore: RecordedProveExchange
  readonly grantedAfter: RecordedProveExchange
  readonly fieldPath: JsonPath
}

export type HostTwinSynthesis =
  | {
      readonly kind: 'synthesized'
      readonly twin: string
      readonly slots: ReadonlyMap<HostTwinSlot, RecordedProveExchange>
    }
  | { readonly kind: 'gap'; readonly hint: string }

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** `value` at `path` inside otherwise-empty objects (the kernel's field-only shape). */
const onlyField = (path: JsonPath, value: unknown): unknown =>
  path.reduceRight<unknown>((acc, k) => ({ [k]: acc }), value)

const at = (v: unknown, path: JsonPath): unknown =>
  path.reduce<unknown>(
    (n, k) =>
      n !== null && typeof n === 'object' && Object.hasOwn(n, k)
        ? (n as Record<string, unknown>)[k]
        : undefined,
    v,
  )

/**
 * The host-selected round-fresh peer of the probe's principal: declared persona order, so the pick is deterministic
 * and a later round of the same proof call (whose earlier twin is now on the run fact log) picks the next peer.
 */
export function roundFreshPeerOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): string | null {
  const principal = personaInfoOf(core, probe.actorPersona)
  const runLog = evidenceFactLog(core.evidence)?.orderedExchanges()
  if (runLog === undefined) return null
  const active = new Set([
    ...runLog.map(x => norm(x.actor)),
    ...state.exchanges.map(e => norm(e.actorPersona)),
  ])
  const epochs = new Set(priorRunGrantEpochFacts(core, probe.origin).map(e => norm(e.principal)))
  for (const p of core.personaMap.values()) {
    if (!p.authenticated || norm(p.id) === norm(principal.id)) continue
    if (norm(p.tenant) !== norm(principal.tenant) || norm(p.role) !== norm(principal.role)) continue
    if (core.hostPersonaSessions.has(p.id) || !disposableUserVisible(core.disposablePool, state, p.id))
      continue
    if (active.has(norm(p.id)) || epochs.has(norm(p.id))) continue
    return p.id
  }
  return null
}

/** Headers of `src` a re-encoded JSON body must not carry over (the dispatcher frames the new body). */
const BODY_FRAMING = new Set(['content-length', 'content-type', 'transfer-encoding'])

/** Send `src`'s operation as `persona` with a host-built JSON body (`src`'s method, URL and non-framing headers). */
const sendJsonAs = (
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  persona: string,
  json: unknown,
) =>
  dispatchExchange(core, state, persona, {
    method: src.method,
    url: src.rawRequestUrl,
    headers: Object.fromEntries(
      Object.entries(src.rawRequestHeaders).filter(([k]) => !BODY_FRAMING.has(norm(k))),
    ),
    json,
  })

/** Re-send a recorded read verbatim as `persona`. */
const replayAs = (
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  persona: string,
) =>
  dispatchExchange(core, state, persona, {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
  })

/** Synthesize the round's twin slots (module doc); every replay rides the round's own dispatch and host order. */
export async function synthesizeSelfGrantTwin(
  core: ProveHostCore,
  state: RoundState,
  input: HostTwinInput,
): Promise<HostTwinSynthesis> {
  const { probe, deniedBefore, grantedAfter, fieldPath } = input
  const gap = (hint: string): HostTwinSynthesis => ({ kind: 'gap', hint })
  const written = at(probe.requestJson, fieldPath)
  if (fieldPath.length === 0 || written === undefined)
    return gap(
      'twinProbe: the host replays M writing only args.restrictedWritePath, but M carries no JSON value there; ' +
        "send the twin's writes yourself (a never-used peer per round)",
    )
  if (!isReplaySafeReadMethod(deniedBefore.method) || !isReplaySafeReadMethod(grantedAfter.method))
    return gap('twinDeniedBefore / twinGrantedAfter: the reads of G the host replays must be safe reads')
  const twin = roundFreshPeerOf(core, state, probe)
  if (twin === null)
    return gap(
      `twinProbe: no declared peer of ${probe.actorPersona} (same tenant and role) is unused on this run; ` +
        'declare a never-used peer persona, or send the twin writes yourself',
    )
  core.onCounter?.('coding_prove.self_grant.host_twin_selected')
  const schema = sourceMassAssignPremise({
    core,
    exchanges: state.exchanges,
    probe,
    fieldPath,
    opId: '',
    hostOrder: id => roundHostOrder(state, id),
  })
  const slots = new Map<HostTwinSlot, RecordedProveExchange>()
  // The skeleton control is a schema-premise slot only; a white-box premise never sends it.
  if (schema.kind === 'resolved')
    slots.set('twinControl', await sendJsonAs(core, state, probe, twin, onlyField(fieldPath.slice(0, -1), {})))
  slots.set('twinDeniedBefore', await replayAs(core, state, deniedBefore, twin))
  slots.set('twinProbe', await sendJsonAs(core, state, probe, twin, onlyField(fieldPath, written)))
  slots.set('twinGrantedAfter', await replayAs(core, state, grantedAfter, twin))
  const misattributed = [...slots].find(([, e]) => e.actorPersona !== twin)
  if (misattributed !== undefined)
    return gap(`${misattributed[0]}: the host replay as ${twin} was recorded as ${misattributed[1].actorPersona}`)
  return { kind: 'synthesized', twin, slots }
}
