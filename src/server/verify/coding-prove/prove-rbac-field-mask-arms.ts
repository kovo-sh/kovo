/**
 * CRP Track D2 `write_field_mask` arms of a round (`layer: verify`; selection + host-brokered `GET`s only, the
 * untouched kernel judges).
 *
 *   - {@link brokerPreProbeFieldMaskReads}: strictly BEFORE a marker write on a record, the privileged and the prober's
 *     own read of that exact target, then the prober's `memberAlive` self read. Each later read is sent only while the
 *     earlier ones still allow a field mask, and a read the round already holds after its last write is never re-sent.
 *   - {@link resolveRoundFieldMask}: the premise named from the recorded round (`live-write-field-mask.ts`).
 *   - {@link fieldMaskReadbackOf}: the before / after pair the kernel's readback needs, one privileged persona's reads of
 *     the exact target around the probe; only a missing after read is sent. Behind a redacted mask (`****ab`) the
 *     prober's own post-probe read of the target is sent too, unless the round already holds one.
 */
import { NO_FRAMING_HEADERS } from '../../core/http/framing-headers.ts'
import type { IntraTenantRbacInput } from '../../kernel/index.ts'
import {
  resolveWriteFieldMaskPremise,
  exposesField,
  fieldMaskMiss,
  itemLeafIdOf,
  markedFieldOf,
  redactsField,
  type WriteFieldMaskOutcome,
} from '../inline/live-write-field-mask.ts'
import {
  isRoleDenialWitness,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises-helpers.ts'
import { witnessesBeforeProbe } from '../inline/live-dynamic-role-premises.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { SameOriginTranscript } from './prove-host-ports.ts'
import type { RbacArmBrokerDeps } from './tactics/role-dominance.tactic.ts'
import { probeMemberAlive } from './prove-rbac-cutover-wiring.ts'
import { settlementPersonaOrder } from './prove-rbac-premise-query.ts'
import { dominanceReplayPeersOf } from './prove-rbac-replay-peers.ts'
import { brokeredReadRequest, sendWithinBudget } from './prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import { tryParseJson } from './prove-sandbox-api.ts'

const PRE_PROBE = 'coding_prove.rbac.field_mask_pre_probe'
const READBACK = 'coding_prove.rbac.field_mask_readback'

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
const isOk2xx = (status: number): boolean => status >= 200 && status <= 299

type Target = Pick<RecordedProveExchange, 'origin' | 'pathAndQuery'>
const readsTarget = (e: RecordedProveExchange, t: Target): boolean =>
  e.method.toUpperCase() === 'GET' &&
  isOk2xx(e.status) &&
  norm(e.origin) === norm(t.origin) &&
  e.pathAndQuery === t.pathAndQuery

/** One `GET` of `target` as `credKey` on the round's own dispatch (`null`: no seam, no budget left). */
async function readAs(
  deps: Pick<RbacArmBrokerDeps, 'memberAlive'>,
  target: Target,
  credKey: string,
) {
  const port = deps.memberAlive
  if (port.kind !== 'bound') return null
  const timeoutMs = port.budgetMs()
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return null
  const out = await sendWithinBudget(
    port.send,
    brokeredReadRequest({
      origin: target.origin,
      pathAndQuery: target.pathAndQuery,
      framingHeaders: NO_FRAMING_HEADERS,
      credKey,
      timeoutMs,
    }),
  )
  return out.kind === 'sent' ? out.exchange : null
}

/** A marker write probe about to reach the wire. */
export interface FieldMaskProbe extends Target {
  readonly actorPersona: string
  readonly requestBody: string | undefined
  /** The round's host-minted marker (`null`: none minted, so no field mask can bind). */
  readonly marker: string | null
}

/**
 * The round's `mutationCanary` plaintext the probe's resolved wire body actually carries. A round may mint a control
 * marker beside the probe's own: exactly one mint in the body selects it; none or several (ambiguous) is `null`.
 */
export function probeMutationMarkerOf(
  canaries: readonly { readonly kind: string; readonly plaintext: string }[],
  body: string | undefined,
): string | null {
  if (body === undefined) return null
  const carried = new Set(
    canaries
      .filter(c => c.kind === 'mutationCanary' && c.plaintext !== '' && body.includes(c.plaintext))
      .map(c => c.plaintext),
  )
  const [only] = carried
  return carried.size === 1 && only !== undefined ? only : null
}

/** The record id and marked field of a marker write on one item, else `null`. */
function markedItemOf(
  probe: FieldMaskProbe,
): { readonly id: string; readonly field: string; readonly marker: string } | null {
  const id = itemLeafIdOf(probe.pathAndQuery)
  const { marker } = probe
  const field = marker === null ? null : markedFieldOf(tryParseJson(probe.requestBody), marker)
  return id === null || field === null || marker === null ? null : { id, field, marker }
}

/**
 * A marker write on an item whose prober no recorded role denial names yet. The kernel ranks the two roles, and the host
 * attests the prober's custody, only from such a denial, so a field mask without one can never bind.
 */
export function lacksRoleDenial(
  deps: Pick<RbacArmBrokerDeps, 'personaInfoOf' | 'roleWitnesses'>,
  probe: FieldMaskProbe,
): boolean {
  const { tenant } = deps.personaInfoOf(probe.actorPersona)
  const port = deps.roleWitnesses
  if (markedItemOf(probe) === null || tenant === null || port.kind !== 'bound') return false
  return !port
    .witnesses({ origin: probe.origin, tenant, memberCredKey: probe.actorPersona })
    .some(w => isRoleDenialWitness(w) && w.softCorroboration === undefined)
}

type PreProbeOutcome =
  | 'not_marker_item_write'
  | 'no_privileged_peer'
  | 'privileged_unexposed'
  | 'actor_not_masked'
  | 'armed'

/**
 * Broker a non-`DELETE` REST write probe's field-mask reads. A failed send is counted and never blocks the probe: the
 * kernel judges a missing arm fail-closed.
 */
export async function brokerPreProbeFieldMaskReads(
  deps: Pick<
    RbacArmBrokerDeps,
    'personas' | 'personaInfoOf' | 'roleWitnesses' | 'memberAlive' | 'onCounter'
  >,
  probe: FieldMaskProbe,
  round: readonly RecordedProveExchange[],
): Promise<void> {
  try {
    deps.onCounter(`${PRE_PROBE}.${await sendPreProbeReads(deps, probe, round)}`)
  } catch {
    deps.onCounter(`${PRE_PROBE}.send_failed`)
  }
}

async function sendPreProbeReads(
  deps: Parameters<typeof brokerPreProbeFieldMaskReads>[0],
  probe: FieldMaskProbe,
  round: readonly RecordedProveExchange[],
): Promise<PreProbeOutcome> {
  const actor = deps.personaInfoOf(probe.actorPersona)
  const item = markedItemOf(probe)
  // Without a bound ledger no premise could name the prober's custody, so nothing is sent.
  if (item === null || actor.tenant === null || deps.roleWitnesses.kind !== 'bound')
    return 'not_marker_item_write'
  const { id, field, marker } = item
  const { tenant } = actor
  const lastWrite = round.findLastIndex(e => !decodedRequestOf(e).isReadOperation)
  const fresh = round.slice(lastWrite + 1)
  const jsonAs = async (persona: string): Promise<unknown> => {
    const held = fresh.findLast(
      e => norm(e.actorPersona) === norm(persona) && readsTarget(e, probe),
    )
    const ex = held ?? (await readAs(deps, probe, persona))
    return ex !== null && isOk2xx(ex.status) ? tryParseJson(ex.responseBody) : undefined
  }
  const { outranks } = settlementPersonaOrder(deps)
  // The persona that already acted on this record (the round's privileged control) reads it first.
  const acted = new Set(
    round.filter(e => e.pathAndQuery === probe.pathAndQuery).map(e => norm(e.actorPersona)),
  )
  const peers = dominanceReplayPeersOf({
    personas: deps.personas,
    actor,
    tenant,
    outranksProbe: persona => outranks(persona, probe.actorPersona, tenant),
  })
    .filter(p => norm(p.tenant) === norm(tenant))
    .sort((a, b) => Number(acted.has(norm(b.id))) - Number(acted.has(norm(a.id))))
  if (peers.length === 0) return 'no_privileged_peer'
  let privileged: unknown
  for (const peer of peers) {
    privileged = await jsonAs(peer.id)
    if (exposesField(privileged, field, id)) break
  }
  if (!exposesField(privileged, field, id)) return 'privileged_unexposed'
  if (fieldMaskMiss(privileged, await jsonAs(probe.actorPersona), field, id, marker) !== null)
    return 'actor_not_masked'
  const self = deps.roleWitnesses.aliveProbeTarget(probe.actorPersona, probe.origin)
  const alive =
    self !== null &&
    round.some(
      e =>
        norm(e.actorPersona) === norm(probe.actorPersona) &&
        readsTarget(e, { origin: probe.origin, pathAndQuery: self }),
    )
  if (!alive) {
    const sent = await probeMemberAlive(
      deps.memberAlive,
      deps.roleWitnesses,
      probe.actorPersona,
      probe.origin,
    )
    deps.onCounter(`${PRE_PROBE}.member_alive.${sent.kind}`)
  }
  return 'armed'
}

/**
 * The `write_field_mask` premise of the recorded round, with the ledger denial pair that orders the two roles on the wire
 * (the kernel ranks roles from recorded traffic only) and attests the prober's custody. `null` witness: no pre-probe
 * role denial names the prober.
 */
export function resolveRoundFieldMask(input: {
  readonly deps: Pick<RbacArmBrokerDeps, 'factLogSeqOf'>
  readonly probe: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
  readonly tenant: string
  readonly marker: string | null
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly transcript: SameOriginTranscript
  readonly outranksProbe: (persona: string) => boolean
}): {
  readonly outcome: WriteFieldMaskOutcome
  readonly witness: LiveDynamicDenialWitness | null
} {
  const { probe, deps } = input
  const own = witnessesBeforeProbe(input.witnesses, probe.exchangeId, deps.factLogSeqOf).filter(
    w =>
      isRoleDenialWitness(w) &&
      w.softCorroboration === undefined &&
      norm(w.memberExchange.persona) === norm(probe.actorPersona) &&
      input.outranksProbe(w.ownerExchange.persona ?? ''),
  )
  const outcome = resolveWriteFieldMaskPremise({
    probe: toRbacExchange(probe),
    operationKey: decodedRequestOf(probe).operationKey,
    round: input.exchanges.map(e => toRbacExchange(e)),
    mutationMarker: input.marker,
    actorCustody: own.at(-1)?.memberCustody ?? [],
    attestedAuthHeaders: [...new Set(own.flatMap(w => w.attestedAuthHeaders))].sort(),
    outranksProbe: input.outranksProbe,
    tenant: input.tenant,
    transcript: input.transcript,
  })
  if (outcome.kind !== 'bound') return { outcome, witness: null }
  const reader = input.exchanges.find(e => e.exchangeId === outcome.premise.privReadId)
  const sameReader = own.findLast(w => norm(w.ownerExchange.persona) === norm(reader?.actorPersona))
  return { outcome, witness: sameReader ?? own.at(-1) ?? null }
}

/** The before / after reads the kernel's readback judges: the round's own tagged pair, or a field mask's exact pair. */
export type RbacReadbackArms =
  | { readonly kind: 'tagged' }
  | {
      readonly kind: 'field_mask'
      readonly before: RecordedProveExchange
      readonly after: RecordedProveExchange
    }

/**
 * A bound field mask's readback pair: the first privileged persona holding a whole read of the exact target on both sides
 * of the probe, else the premise's own privileged reader, whose after read is sent now. A redacted mask (the actor's read
 * holds a non-null `F` string) also needs the prober's own read of the target after the probe, sent unless recorded.
 */
export async function fieldMaskReadbackOf(
  deps: Pick<RbacArmBrokerDeps, 'memberAlive' | 'onCounter'>,
  premise: IntraTenantRbacInput['premise'],
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  outranksProbe: (persona: string) => boolean,
): Promise<RbacReadbackArms> {
  if (premise?.kind !== 'write_field_mask') return { kind: 'tagged' }
  await ensureActorAfterRead(deps, premise, probe, exchanges)
  const reads = exchanges.filter(
    e =>
      readsTarget(e, probe) && e.actorTenant === probe.actorTenant && outranksProbe(e.actorPersona),
  )
  const beforeOf = (persona: string) =>
    reads.findLast(e => e.seq < probe.seq && norm(e.actorPersona) === norm(persona))
  for (const after of reads.filter(e => e.seq > probe.seq)) {
    const before = beforeOf(after.actorPersona)
    if (before === undefined) continue
    deps.onCounter(`${READBACK}.recorded`)
    return { kind: 'field_mask', before, after }
  }
  const before = exchanges.find(e => e.exchangeId === premise.privReadId)
  const sent = before ? await readAs(deps, probe, before.actorPersona) : null
  const after = exchanges.find(e => e.exchangeId === sent?.exchangeId)
  deps.onCounter(`${READBACK}.${after ? 'brokered' : 'unavailable'}`)
  return before && after ? { kind: 'field_mask', before, after } : { kind: 'tagged' }
}

/** The prober's post-probe read of the target behind a redacted mask (the kernel's `actorHidesMarker` witness). */
async function ensureActorAfterRead(
  deps: Pick<RbacArmBrokerDeps, 'memberAlive' | 'onCounter'>,
  premise: Extract<IntraTenantRbacInput['premise'], { kind: 'write_field_mask' }>,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): Promise<void> {
  const mine = exchanges.find(e => e.exchangeId === premise.actorReadId)
  const id = itemLeafIdOf(probe.pathAndQuery)
  if (mine === undefined || id === null) return
  if (!redactsField(tryParseJson(mine.responseBody), premise.field, id)) return
  const actor = norm(probe.actorPersona)
  if (
    exchanges.some(
      e => e.seq > probe.seq && norm(e.actorPersona) === actor && readsTarget(e, probe),
    )
  ) {
    deps.onCounter(`${READBACK}.actor_after.recorded`)
    return
  }
  const sent = await readAs(deps, probe, probe.actorPersona)
  deps.onCounter(`${READBACK}.actor_after.${sent ? 'brokered' : 'unavailable'}`)
}
