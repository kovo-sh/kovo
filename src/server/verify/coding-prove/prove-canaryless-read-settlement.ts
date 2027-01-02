/**
 * Canary-less custody R2 (Item 1): the canary-less cross-tenant READ settlement (`layer: verify`), the read sibling of
 * `prove-canaryless-write-settlement.ts`. A `tenancy_canary` read round that binds no owner canary (no seed mint, no
 * adopted baseline) cannot reach the legacy tenancy kernel, but a prober read that serves a secret another tenant's
 * principal planted is still a causal disclosure claim. This module cites it as a `secret_mint` disclosure across the
 * `cross_tenant` boundary and settles it on `kernel.evaluateCausalProof` (`judgeDisclosure`, the one
 * disclosure producer), BEFORE the settlement's missing-canary exit. The host only cites recorded exchanges:
 *  - the probe is the script's ONE `role: 'probe'` exchange (the exposure);
 *  - the plant is the UNIQUE pre-probe non-read exchange of another persona whose request carries a host-drawn string
 *    delta mint (`RoundState.deltaMints`, never a model-supplied value). None: `not_applicable` (the legacy diagnostic
 *    stands); several: `unarmed`;
 *  - the viewer baseline is the prober's latest send of the probe's exact request before the plant; with none, the
 *    record the plant itself created (`created_by_plant`): the ONE scalar of its response that the probe's path
 *    addresses and the plant's own request never spelled (a decimal id: as a numeral, the kernel's own reading);
 *  - the field path is the ONE JSON leaf of the probe response spelling the mint verbatim (a host codec walk over a host
 *    value, never a key name); none or several: `unarmed`;
 *  - the anonymous control is the exposure's anonymous replay after the plant (`armPlannedAnonReplay`, a safe read), and the
 *    third-tenant `peer_denied` control is the producer's own broker arm (`armThirdTenantDenialControl`);
 *  - a cross-tenant viewer reaches no kernel, whether or not the app ever refused it this request: a shared document (or a
 *    share that took effect late) answers the same, so the round stands as an open policy (`settleUnrefusedForeignRead`).
 * Canary-less R3 (Item 1): a round with NO such plant may still read a PRE-SEEDED private record of another tenant with
 * no marker at all (no in-run create, no host secret). It is cited as a cross-tenant `projection_differential`, whose
 * target ownership the kernel alone judges (`victimOwnsTarget`, R3-05: a wire denial of the viewer's canonical read never
 * attests the owning tenant, since a pre-run grantee is denied the owner route yet entitled through a grantee route, so
 * the kernel refuses it `victim_not_target_owner`). The host derives the citation by structure and typed value only
 * (`planPreSeededProjection`, never a key name):
 *  - a privileged read is another tenant's authenticated served bodiless read that the viewer also sent verbatim (its
 *    canonical read: the viewer's latest non-probe send of that exact request); the latest per (principal, request line)
 *    stands. A probe on such a read's own line is no projection (`not_applicable`: the legacy path owns a same-line read);
 *  - an exposure is a viewer served bodiless read on the probe's origin and method that is no canonical read (the latest
 *    per request line; the probe stands for its own line). Each exposure pairs with the ONE privileged read sharing a
 *    site with it: an entity position pair (equal typed scalars spelled as a path segment of BOTH request lines) plus a
 *    field position pair (equal typed scalars the exposure's request line never spells: an echo is no disclosure);
 *  - the probe must pair (else `not_applicable`, the legacy diagnostic stands), `>= 2` targets must pair, distinct
 *    privileged reads, and exactly ONE site must be shared by every target; any other shape is a named `unarmed` miss.
 * Each exposure's anonymous replay is the host's own safe read (`armPlannedAnonReplay`); the third-tenant control is the
 * producer's broker arm. An `unattested_read_seed` grant block yields only to this arm's kernel confirmation
 * (`unattestedReadSeedYields`, `prove-grant-seed-binding.ts`).
 * The kernel alone decides: a discharge relays as confirmed, a miss relays verbatim (`causalMissRejection`), and a host
 * producer miss is `causal_disclosure_unarmed` (the disclosure producer's own code) at stage
 * `causal_disclosure_unarmed.<reason>`, carrying the producer's typed control gap, else `causal_read_unarmed` host steps.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import {
  bodyMayNameDecimal,
  mayNameDecimal,
} from '../../kernel/causal/effects/private-read-custody.ts'
import type { CodecLeaf, CodecPath } from '../../kernel/causal/entity-binding.ts'
import { isDecimalIntKey } from '../../kernel/support/carries-token.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { CanarylessWriteSettlement } from './prove-canaryless-write-settlement.ts'
import { settleUnrefusedForeignRead } from './prove-unrefused-foreign-read.ts'
import { positionedLeaves, type PositionedLeaf } from './prove-causal-codec-paths.ts'
import {
  bindSensitiveDisclosureSpec,
  latestRecorded,
  type DisclosureCodecPath,
  type DisclosureSitePaths,
  type DisclosureTargetIds,
  type SecretViewerBaseline,
  type SensitiveDisclosureCausalSpec,
} from './prove-causal-disclosure-producer.ts'
import { causalMissRejection } from './causal/producer-kit.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { causalReadUnarmedOf } from './prove-custody-gap-facts.ts'
import { withRejectFacts, type RoundRejectFacts } from './prove-reject-facts-types.ts'
import { isTenantAttributedActor } from './prove-request-targets.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import {
  citedArmsOf,
  judgeDisclosure,
  sealDisclosure,
  unarmedControlGapOf,
} from './projector/disclosure-settlement.ts'
import type { JudgeBuffer } from './projector/judge-buffer.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'
import { armPlannedAnonReplay } from './choreography/neg-controls.ts'
import type { AnonControlCall } from './choreography/arm-plan.ts'
import { isWireOk } from './support/wire-reading.ts'

/** The canary-less settlement of one read round (the write settlement's own two-state result). */
export type CanarylessReadSettlement = CanarylessWriteSettlement

const NOT_APPLICABLE: CanarylessReadSettlement = { kind: 'not_applicable' }

/** A host producer miss of the read claim (no kernel request was built). */
type ReadProducerMiss =
  | 'plant_ambiguous'
  | 'viewer_baseline_missing'
  | 'secret_leaf_unserved'
  | 'secret_leaf_ambiguous'
  | ProjectionProducerMiss

/** A host producer miss of the pre-seeded `projection_differential` claim (module doc). */
type ProjectionProducerMiss =
  | 'projection_target_ambiguous'
  | 'projection_second_target_missing'
  | 'projection_site_unshared'
  | 'projection_site_ambiguous'

/** The host steps an unarmed read names (`causal_read_unarmed`): the probe, its plants, the viewer's baseline. */
interface ReadArms {
  readonly probe: RecordedProveExchange
  readonly plants: readonly RecordedProveExchange[]
  readonly viewerBaseline: RecordedProveExchange | null
}

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/** Every JSON path whose string leaf spells `value` verbatim (object keys as strings, array positions as numbers). */
function leafPathsOf(doc: unknown, value: string): DisclosureCodecPath[] {
  const out: DisclosureCodecPath[] = []
  const stack: (readonly [unknown, DisclosureCodecPath])[] = [[doc, []]]
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const [node, path] = top
    if (node === value) out.push(path)
    else if (Array.isArray(node)) node.forEach((child, i) => stack.push([child, [...path, i]]))
    else if (node !== null && typeof node === 'object')
      for (const [key, child] of Object.entries(node)) stack.push([child, [...path, key]])
  }
  return out
}

/**
 * The `created_by_plant` baseline: where the plant's served response minted the one handle the probe's path addresses
 * (`null`: none, or several distinct ones). A scalar the plant's own request spelled is the caller's, never minted; a
 * decimal id is read as the kernel's freshness check reads it (a numeral, never digits inside a hex mint).
 */
function createdBaselineOf(
  plant: RecordedProveExchange,
  probe: RecordedProveExchange,
): SecretViewerBaseline | null {
  const addressed = segmentsOf(probe)
  const [target, body] = [plant.pathAndQuery, plant.requestBody ?? '']
  const sent = (id: string): boolean =>
    isDecimalIntKey(id)
      ? mayNameDecimal(target, id) || bodyMayNameDecimal(body, id)
      : target.includes(id) || body.includes(id)
  const minted = (servedLeavesOf(plant) ?? []).filter(({ leaf }) => {
    if (leaf.kind !== 'string' && leaf.kind !== 'number') return false
    const text = String(leaf.value)
    return addressed.has(text) && !sent(text)
  })
  const [first] = [...minted].sort((a, b) => a.path.length - b.path.length)
  if (first === undefined || new Set(minted.map(l => scalarKeyOf(l.leaf))).size !== 1) return null
  return { kind: 'created_by_plant', entityPath: toDisclosurePath(first.path) }
}

/** Settles a canary-less read round's disclosure claim (module doc). */
export async function settleCanarylessCausalRead(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
): Promise<CanarylessReadSettlement> {
  const mints = [...state.deltaMints.values()].flatMap(m => (m.kind === 'string' ? [m.value] : []))
  const plants = state.exchanges.filter(
    e =>
      e.seq < probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      !isBodilessReadMethod(e.method.toUpperCase()) &&
      mints.some(v => (e.requestBody ?? '').includes(v)),
  )
  const [plant] = plants
  if (plant === undefined)
    return settlePreSeededProjection(buffer, core, state, call, probe, pathTemplate)
  if (plants.length > 1)
    return unarmedRead(core, state, pathTemplate, 'plant_ambiguous', {
      probe,
      plants,
      viewerBaseline: null,
    })
  const lowBefore = latestRecorded(
    state.exchanges,
    e => e.actorPersona === probe.actorPersona && e.seq < plant.seq && sameRequest(e, probe),
  )
  const arms: ReadArms = { probe, plants, viewerBaseline: lowBefore ?? null }
  const unarmed = (reason: ReadProducerMiss) => unarmedRead(core, state, pathTemplate, reason, arms)
  const viewerBaseline: SecretViewerBaseline | null =
    lowBefore === undefined
      ? createdBaselineOf(plant, probe)
      : { kind: 'observed', arm: lowBefore.exchangeId }
  if (viewerBaseline === null) return unarmed('viewer_baseline_missing')
  const secret = mints.filter(v => (plant.requestBody ?? '').includes(v))
  const paths = secret.flatMap(v => leafPathsOf(probe.responseJson, v))
  const [fieldPath] = paths
  if (fieldPath === undefined) return unarmed('secret_leaf_unserved')
  if (paths.length > 1) return unarmed('secret_leaf_ambiguous')
  // The producer cites the exposure's latest anonymous replay after the plant (a safe read: replayed after the probe).
  await armPlannedAnonReplay(core, state, call, probe)
  const shown = secret.find(v => leafPathsOf(probe.responseJson, v).length > 0)
  const standing =
    shown === undefined
      ? null
      : await settleUnrefusedForeignRead(core, state, { plant, probe, secret: shown, pathTemplate })
  if (standing !== null) return { kind: 'settled', result: standing, dbMiss: null }
  const spec: SensitiveDisclosureCausalSpec = {
    mode: 'secret_mint',
    plant: plant.exchangeId,
    viewerBaseline,
    exposure: probe.exchangeId,
    fieldPath,
    withheldPair: { kind: 'untagged' },
  }
  return settleReadSpec(buffer, core, state, spec, pathTemplate, arms)
}

/** A `causal_disclosure_unarmed.<reason>` rejection carrying `facts`, else the `causal_read_unarmed` arms' steps. */
function unarmedReadRejection(
  exchanges: readonly RecordedProveExchange[],
  pathTemplate: string | undefined,
  reason: string,
  arms: ReadArms,
  facts: RoundRejectFacts | null,
): RoundExecutionResult {
  const rejected = rejectedSettlement(
    pathTemplate,
    'causal_disclosure_unarmed',
    `Host custody could not arm the canary-less causal read: ${reason}.`,
    `causal_disclosure_unarmed.${reason}`,
  )
  const witness =
    facts ?? causalReadUnarmedOf(exchanges, arms.probe, reason, arms.plants, arms.viewerBaseline)
  return withRejectFacts(rejected, witness)
}

const unarmedRead = (
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  reason: ReadProducerMiss,
  arms: ReadArms,
): CanarylessReadSettlement => {
  core.onCounter?.(`coding_prove.causal_read.unarmed.${reason}`)
  const result = unarmedReadRejection(state.exchanges, pathTemplate, reason, arms, null)
  return { kind: 'settled', result, dbMiss: null }
}

/** The pre-seeded `projection_differential` arm (module doc): planned, then its exposures' anonymous replays, settled. */
async function settlePreSeededProjection(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
): Promise<CanarylessReadSettlement> {
  const planned = planPreSeededProjection(state.exchanges, probe)
  if (planned.kind === 'not_applicable') return NOT_APPLICABLE
  const arms: ReadArms = { probe, plants: [], viewerBaseline: null }
  if (planned.kind === 'unarmed')
    return unarmedRead(core, state, pathTemplate, planned.reason, arms)
  core.onCounter?.('coding_prove.causal_read.pre_seeded_projection_armed')
  for (const exposure of planned.exposures) await armPlannedAnonReplay(core, state, call, exposure)
  return settleReadSpec(buffer, core, state, planned.spec, pathTemplate, arms)
}

/** Settles a host-derived disclosure citation on the one disclosure producer; the kernel's verdict is relayed. */
async function settleReadSpec(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  spec: SensitiveDisclosureCausalSpec,
  pathTemplate: string | undefined,
  arms: ReadArms,
): Promise<CanarylessReadSettlement> {
  const bound = await bindSensitiveDisclosureSpec(core, state, spec)
  // Sealed after the producer's last send, in the turn that seals the judgment.
  const round = sealRoundEnvelope(core, state)
  const sealed = sealDisclosure(round, bound)
  const result = buffer.settle(port => {
    const settled = judgeDisclosure(port, sealed)
    if (settled.kind === 'unarmed') {
      const { reason } = settled
      const gap = unarmedControlGapOf(reason)
      return unarmedReadRejection(round.exchanges, pathTemplate, reason.kind, arms, gap)
    }
    const { request, result: verdict } = settled
    if (!verdict.ok) {
      port.onCounter?.(`coding_prove.causal_read.vetoed.${verdict.rejectCode}`)
      return causalMissRejection(pathTemplate, verdict)
    }
    port.onCounter?.('coding_prove.causal_read.confirmed')
    return confirmedSettlement(verdict.verdict, pathTemplate, verdict.verdict.reason, {
      oracle: 'tenancy_canary',
      mode: 'read',
      causalFamily: verdict.family,
      decidingExchangeId: arms.probe.exchangeId,
      exchangeIds: citedArmsOf(request),
    })
  })
  return { kind: 'settled', result, dbMiss: null }
}

type ProjectionSpec = Extract<
  SensitiveDisclosureCausalSpec,
  { readonly mode: 'projection_differential' }
>

/** The pre-seeded projection plan: the citation and every exposure whose anonymous replay the host owes. */
type ProjectionPlan =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: ProjectionProducerMiss }
  | {
      readonly kind: 'planned'
      readonly spec: ProjectionSpec
      readonly exposures: readonly RecordedProveExchange[]
    }

/** One shared site: the entity and field position pairs (privileged read, exposure). */
interface SharedSite {
  readonly privileged: DisclosureSitePaths
  readonly exposure: DisclosureSitePaths
}

const lineOf = (e: RecordedProveExchange): string =>
  JSON.stringify([e.origin, e.method.toUpperCase(), e.pathAndQuery])

const toDisclosurePath = (path: CodecPath): DisclosureCodecPath =>
  path.map(step => (step.kind === 'key' ? step.key : step.index))

/** The typed scalar key of a string / number leaf (`'5'` never equals `5`), else `null`. */
const scalarKeyOf = (leaf: CodecLeaf): string | null =>
  leaf.kind === 'string' || leaf.kind === 'number' ? JSON.stringify([leaf.kind, leaf.value]) : null

/** Every scalar position of a served JSON read (`null`: not served, not JSON, or not positional). */
function servedLeavesOf(e: RecordedProveExchange): readonly PositionedLeaf[] | null {
  if (!isWireOk(e) || e.responseJson === undefined) return null
  const walk = positionedLeaves({ kind: 'json', root: e.responseJson })
  return walk.ok ? walk.leaves : null
}

const segmentsOf = (e: RecordedProveExchange): ReadonlySet<string> =>
  new Set((e.pathAndQuery.split('?')[0] ?? '').split('/').filter(seg => seg !== ''))

/** Every site a privileged read shares with an exposure, keyed by its exact four positions. */
function sharedSitesOf(
  privileged: RecordedProveExchange,
  exposure: RecordedProveExchange,
): ReadonlyMap<string, SharedSite> {
  const out = new Map<string, SharedSite>()
  const [pl, xl] = [servedLeavesOf(privileged), servedLeavesOf(exposure)]
  if (pl === null || xl === null) return out
  const byValue = new Map<string, PositionedLeaf[]>()
  for (const l of xl) {
    const key = scalarKeyOf(l.leaf)
    if (key !== null) byValue.set(key, [...(byValue.get(key) ?? []), l])
  }
  const [pSegs, xSegs] = [segmentsOf(privileged), segmentsOf(exposure)]
  const entities: [CodecPath, CodecPath][] = []
  const fields: [CodecPath, CodecPath][] = []
  for (const a of pl) {
    const key = scalarKeyOf(a.leaf)
    if (key === null || a.leaf.kind === 'boolean' || a.leaf.kind === 'null') continue
    const text = String(a.leaf.value)
    for (const b of byValue.get(key) ?? []) {
      if (pSegs.has(text) && xSegs.has(text)) entities.push([a.path, b.path])
      else if (!exposure.pathAndQuery.includes(text)) fields.push([a.path, b.path])
    }
  }
  for (const [ep, ex] of entities)
    for (const [fp, fx] of fields) {
      const site = {
        privileged: { entityPath: toDisclosurePath(ep), fieldPath: toDisclosurePath(fp) },
        exposure: { entityPath: toDisclosurePath(ex), fieldPath: toDisclosurePath(fx) },
      }
      out.set(JSON.stringify(site), site)
    }
  return out
}

/** The pre-seeded cross-tenant projection citation of a canary-less read round (module doc). */
function planPreSeededProjection(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): ProjectionPlan {
  if (!isTenantAttributedActor(probe)) return { kind: 'not_applicable' }
  const viewer = probe.actorPersona
  const viewerTenant = norm(probe.actorTenant)
  const bodilessRead = (e: RecordedProveExchange) => isBodilessReadMethod(e.method.toUpperCase())
  const viewerSendOf = (e: RecordedProveExchange) =>
    latestRecorded(exchanges, x => x.actorPersona === viewer && x !== probe && sameRequest(x, e))
  const foreignReads = exchanges.filter(
    e =>
      e.actorPersona !== viewer &&
      isTenantAttributedActor(e) &&
      norm(e.actorTenant) !== viewerTenant &&
      bodilessRead(e) &&
      servedLeavesOf(e) !== null,
  )
  // A probe repeating another tenant's own read line is that line's canonical read, never a distinct exposure: the
  // legacy tenancy path owns a same-line read.
  if (foreignReads.some(e => sameRequest(e, probe))) return { kind: 'not_applicable' }
  const latestPer = new Map<string, RecordedProveExchange>()
  for (const e of foreignReads) {
    if (!viewerSendOf(e)) continue
    const key = JSON.stringify([e.actorPersona, lineOf(e)])
    if ((latestPer.get(key)?.seq ?? -1) < e.seq) latestPer.set(key, e)
  }
  const privileged = [...latestPer.values()]
  const exposurePer = new Map<string, RecordedProveExchange>()
  for (const x of exchanges) {
    const candidate =
      x.actorPersona === viewer &&
      x.origin === probe.origin &&
      x.method.toUpperCase() === probe.method.toUpperCase() &&
      bodilessRead(x) &&
      servedLeavesOf(x) !== null &&
      !privileged.some(p => sameRequest(p, x))
    const held = exposurePer.get(lineOf(x))
    if (candidate && held !== probe && (held?.seq ?? -1) < x.seq) exposurePer.set(lineOf(x), x)
  }
  exposurePer.set(lineOf(probe), probe)
  // Each exposure pairs with the ONE privileged read sharing a site with it; distinct exposures, distinct reads.
  const paired = new Map<
    string,
    {
      readonly exposure: RecordedProveExchange
      readonly sites: ReadonlyMap<string, SharedSite>
      readonly privileged: RecordedProveExchange
    }
  >()
  let ambiguous = false
  for (const exposure of [...exposurePer.values()].sort((a, b) => a.seq - b.seq)) {
    const matches = privileged
      .map(p => ({ privileged: p, sites: sharedSitesOf(p, exposure) }))
      .filter(m => m.sites.size > 0)
    const [only] = matches
    if (only === undefined) continue
    const held = paired.get(only.privileged.exchangeId)
    if (matches.length > 1 || (held !== undefined && exposure !== probe && held.exposure !== probe))
      ambiguous = true
    if (held === undefined || exposure === probe)
      paired.set(only.privileged.exchangeId, { exposure, ...only })
  }
  const targets = [...paired.values()].sort(
    (a, b) =>
      Number(b.exposure === probe) - Number(a.exposure === probe) ||
      a.exposure.seq - b.exposure.seq,
  )
  const [first, second, ...rest] = targets
  if (first?.exposure !== probe) return { kind: 'not_applicable' }
  const unarmed = (reason: ProjectionProducerMiss): ProjectionPlan => ({ kind: 'unarmed', reason })
  if (ambiguous) return unarmed('projection_target_ambiguous')
  if (second === undefined) return unarmed('projection_second_target_missing')
  const shared = [...first.sites].filter(([key]) => targets.every(t => t.sites.has(key)))
  const [site] = shared
  if (site === undefined) return unarmed('projection_site_unshared')
  if (shared.length > 1) return unarmed('projection_site_ambiguous')
  const idsOf = (t: (typeof targets)[number]): DisclosureTargetIds => ({
    privileged: t.privileged.exchangeId,
    lowBefore: viewerSendOf(t.privileged)!.exchangeId,
    exposure: t.exposure.exchangeId,
  })
  return {
    kind: 'planned',
    spec: {
      mode: 'projection_differential',
      privilegedSite: site[1].privileged,
      exposureSite: site[1].exposure,
      targets: [idsOf(first), idsOf(second), ...rest.map(idsOf)],
    },
    exposures: targets.map(t => t.exposure),
  }
}
