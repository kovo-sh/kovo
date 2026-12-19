/**
 * C95-S1D: the causal authz arming of a cross-tenant typed-state-delta write (`layer: verify`). The host assembles the
 * id-addressed `CrossTenantDeltaRequest` from its own producers; `prove-host-settlement.ts` settles it through
 * `kernel.evaluateCausalProof` (the authz bridge over the causal evaluator):
 *  - the probe-carried 128-bit `HostDeltaMint` (`RoundState.deltaMints`, S1A);
 *  - host persona tenancy custody (`derivePersonaTenancy`) and the third-tenant `peer_denied` control
 *    (`armThirdTenantDenialControl` → `armForeignTenantPeerControl`, S1B);
 *  - the positional entity / field `CodecPath`s (`toCodecDocument`, `deriveEntityPath`, `deriveDeltaFieldPath`, S1C);
 *  - the anonymous denial (the host's CONTROL_FIRST one, else `ensureAnonControl`'s) and the round's complete fact ledger;
 *  - Gap 2A W0a2 (H2): a pre-probe (CONTROL_FIRST) control is cited only beside the owner's post-control re-read
 *    (`controlOrderMiss`); every armed claim counts its control order;
 *  - PGT-E1: on a bound run log, run-wide grant provenance (`proveCausalRunLedger`: every other run exchange on the
 *    run-wide axis, fresh tenants unattested), the victim persona's host-attested planted row (`plantedRowSlotOf`) as a
 *    `planted_row` anchor, and the entity's own tenant handle in the create response (`entityTenant`);
 *  - K6 on a host-planted row (no seed create): the owner's planted-row read as the create and its `db_plant_custody`
 *    row as the request's `plantedRow` (`plantedSmallDomainRowOf`), judged by the kernel's `host_planted` custody.
 * Every producer miss is an explicit `unarmed` reason (counted by the caller); only the kernel settles a verdict.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecPath,
  type EntityHandle,
} from '../../kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type {
  CausalAuthzResult,
  CausalProofFacadeResult,
  CausalProofRequest,
  CrossTenantDeltaRequest,
} from '../../kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../../kernel/support/tenancy-grant-provenance.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { armThirdTenantDenialControl } from './auto-armer/families/auth-and-controls.ts'
import { derivePersonaTenancy, isControlFirstControlOf } from './prove-causal-arm-broker.ts'
import {
  deriveDeltaFieldPath,
  deriveEntityPath,
  prgCreateLocationRead,
  toCodecDocument,
  type SealedCodecResponse,
} from './prove-causal-codec-paths.ts'
import {
  buildSmallDomainTransitionRequest,
  planSmallDomainTransition,
  postControlReReadMiss,
  type SmallDomainBoundary,
  type SmallDomainEntityOrigin,
  type SmallDomainPlan,
  type SmallDomainTransitionRequest,
} from './prove-causal-small-domain-producer.ts'
import { custodyRowOf, plantedRowSlotOf } from './prove-db-plant-binding.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { plantedWriteAnchorOf } from './prove-planted-write-anchor.ts'
import {
  personaInfoOf,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import { roundFactExchanges } from './prove-identity-binding-settlement.ts'
import { proveCausalRunLedger } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import { carriesBodyTruncatedMark } from './prove-response-helpers.ts'
import type { RoundState } from './prove-round-state.ts'

/** The legacy settlement's picks for a write claim: the victim's create, the owner's baseline and readback. */
export interface CausalDeltaClaim {
  readonly probe: RecordedRoundExchange
  readonly create: RecordedRoundExchange
  readonly baseline: RecordedRoundExchange
  readonly readback: RecordedRoundExchange
}

/**
 * The causal arming of one write claim: not a typed-state delta, a named producer miss, or the kernel request (a
 * 128-bit cross-tenant delta, or K6's mint-free small-domain transition, same-tenant or PGT5-K6 cross-tenant).
 */
export type CausalTenancyDelta =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: CrossTenantDeltaRequest }
  | { readonly kind: 'armed_small_domain'; readonly request: SmallDomainTransitionRequest }

const unarmed = (reason: string): CausalTenancyDelta => ({ kind: 'unarmed', reason })

/** The mint's wire text (`null`: a day-number date, or a boolean / enum mint the kernel refuses as a delta). */
function mintText(mint: HostDeltaMint): string | null {
  switch (mint.kind) {
    case 'integer':
    case 'string':
      return mint.value
    case 'date':
    case 'boolean':
    case 'enum':
      return null
    default: {
      const unreachable: never = mint
      throw new TypeError(`unknown host delta mint ${JSON.stringify(unreachable)}`)
    }
  }
}

const carriesMint = (probe: RecordedRoundExchange, mint: HostDeltaMint): boolean => {
  const text = mintText(mint)
  return text !== null && (probe.requestBody ?? '').includes(text)
}

/** The ONE round delta mint a write probe carries (`null`: none; two is ambiguous). */
export function probeDeltaMint(
  mints: Iterable<HostDeltaMint>,
  probe: RecordedRoundExchange,
): HostDeltaMint | 'delta_mint_ambiguous' | null {
  const carried = [...mints].filter(m => carriesMint(probe, m))
  return carried.length > 1 ? 'delta_mint_ambiguous' : (carried[0] ?? null)
}

/** A recorded response as host-sealed codec input (a broker-cut body is `truncated`, never decoded). */
export const sealedOf = (ex: RecordedRoundExchange): SealedCodecResponse => ({
  status: ex.status,
  headers: ex.responseHeaders,
  body: carriesBodyTruncatedMark(ex.responseHeaders)
    ? { kind: 'truncated' }
    : { kind: 'complete', text: ex.responseBody },
})

/** Typed handle readings of one request-path segment (a canonical safe-integer segment also reads as a number). */
function handleReadings(segment: string): readonly EntityHandle[] {
  if (segment.length === 0) return []
  const n = Number(segment)
  const numeric = Number.isSafeInteger(n) && String(n) === segment
  return numeric
    ? [
        { kind: 'string', value: segment },
        { kind: 'number', value: n },
      ]
    : [{ kind: 'string', value: segment }]
}

/** The UNIQUE (probe path segment, create position) the victim entity binds at, held by every owner read. */
function entityPathOf(
  probe: RecordedRoundExchange,
  createDoc: CodecDocument,
  reads: readonly CodecDocument[],
): CodecPath | string {
  const bound = probe.path
    .split('/')
    .flatMap(handleReadings)
    .map(handle => deriveEntityPath(createDoc, handle, reads))
    .filter(r => r.ok)
  const [only] = bound
  if (only === undefined) return 'entity_path_unbound'
  return bound.length === 1 ? only.entityPath : 'entity_path_ambiguous'
}

const docOf = (ex: RecordedRoundExchange): CodecDocument => toCodecDocument(sealedOf(ex))
const ownerReadDocs = (claim: CausalDeltaClaim) => [docOf(claim.baseline), docOf(claim.readback)]

/** The create a request cites: its host exchange id and its sealed response document. */
interface CreateAnchor {
  readonly exchangeId: string
  readonly doc: CodecDocument
}

/** PGT5-K6: the host seed's create of a pre-seeded entity (`unattested`: no bound run log or no such create). */
export type SeededCreate =
  | { readonly kind: 'seeded'; readonly anchor: CreateAnchor }
  | { readonly kind: 'unattested' }
  | { readonly kind: 'ambiguous' }

/**
 * PGT5-K6: a pre-seeded entity has no in-round create; its server-minted create is the host seed's own: the UNIQUE
 * prior-run (bound run log) 2xx non-read exchange of the `owner` persona whose sealed response binds exactly one probe
 * path handle that every owner read in `reads` also holds, and whose own request path never carried it. The kernel
 * re-checks every bar (server-minted, strict run order, quiet window, slot, entity tenant); this only picks the id.
 */
export function seededCreateOf(
  core: ProveHostCore,
  state: RoundState,
  claim: {
    readonly probe: RecordedRoundExchange
    readonly owner: string
    readonly reads: readonly RecordedRoundExchange[]
  },
): SeededCreate {
  const run = proveCausalRunLedger(core.evidence, state.exchanges, roundFactExchanges(core, state))
  if (run.kind !== 'run_window') return { kind: 'unattested' }
  const reads = claim.reads.map(docOf)
  const hits = run.priorRunExchanges.flatMap((x): CreateAnchor[] => {
    if (x.actorPersona !== claim.owner || isBodilessReadMethod(x.method.toUpperCase())) return []
    const sealed = sealedRawOf(x)
    if (sealed === null || !isHttp2xx(sealed.status)) return []
    const doc = toCodecDocument(sealed)
    const entityPath = entityPathOf(claim.probe, doc, reads)
    if (typeof entityPath === 'string') return []
    const leaf = readCodecPath(doc, entityPath)
    const segments = (x.pathAndQuery ?? '').split('?')[0]!.split('/')
    if (!leaf.ok || leaf.leaf.kind === 'null' || segments.includes(String(leaf.leaf.value)))
      return []
    return [{ exchangeId: x.exchangeId, doc }]
  })
  const [only] = hits
  if (only === undefined) return { kind: 'unattested' }
  return hits.length === 1 ? { kind: 'seeded', anchor: only } : { kind: 'ambiguous' }
}

/**
 * The create a small-domain request cites: the claim's own (a `302` / `303` PRG create read through the owner
 * baseline's read of exactly its `Location`: `prgCreateLocationRead`), or (PGT5-K6, cross-tenant, the claim's create is
 * the owner's read of a pre-seeded entity) the host seed's create (`seededCreateOf`). No unique seed: the claim's create stands and
 * the kernel judges it (a read is never server-minted), exactly as PGT-E1's `seedCreateOf`.
 */
function createAnchorOf(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  crossTenant: boolean,
): CreateAnchor {
  // Gap 2A W2 (M5b): a PRG create's entity document is the owner baseline's read of exactly its `Location`.
  const prg = prgCreateLocationRead(claim.create, claim.baseline)
  const own = {
    exchangeId: claim.create.exchangeId,
    doc: docOf(prg ? claim.baseline : claim.create),
  }
  if (!crossTenant || !isBodilessReadMethod(claim.create.method.toUpperCase())) return own
  const seeded = seededCreateOf(core, state, {
    probe: claim.probe,
    owner: claim.create.actorPersona,
    reads: [claim.baseline, claim.readback],
  })
  return seeded.kind === 'seeded' ? seeded.anchor : own
}

type VictimAnchor = CrossTenantDeltaRequest['anchor']
type PlantedRow = Extract<VictimAnchor, { readonly kind: 'planted_row' }>['row']

/** The typed reading of `segment` the document holds at `path` (`null`: no reading matches the leaf there). */
function readingAt(doc: CodecDocument, path: CodecPath, segment: string): EntityHandle | null {
  const read = readCodecPath(doc, path)
  if (!read.ok) return null
  const { leaf } = read
  return handleReadings(segment).find(h => h.kind === leaf.kind && h.value === leaf.value) ?? null
}

/**
 * PGT-E1: the victim persona's host-attested planted row whose plaintext the owner's baseline holds at the delta field
 * (`planted_row`: the kernel then binds the create's handle to the planted pk), else the owner readback alone. A
 * pk the create does not hold keeps its string reading, so the kernel refuses it (`planted_pk_unbound`), never skips.
 */
function victimAnchorOf(
  owner: CodingProvePersonaInfo,
  claim: CausalDeltaClaim,
  entityPath: CodecPath,
  fieldPath: CodecPath,
): VictimAnchor | 'planted_row_ambiguous' {
  const baseline = readCodecPath(toCodecDocument(sealedOf(claim.baseline)), fieldPath)
  if (!baseline.ok || baseline.leaf.kind !== 'string') return { kind: 'owner_readback' }
  const plaintext = baseline.leaf.value
  const rows = (owner.seedMarkers ?? [])
    .filter(marker => marker === plaintext)
    .flatMap(marker => custodyRowOf(plantedRowSlotOf([owner], marker)) ?? [])
  const [row] = rows
  if (row === undefined) return { kind: 'owner_readback' }
  if (rows.length > 1) return 'planted_row_ambiguous'
  const createDoc = toCodecDocument(sealedOf(claim.create))
  const pk = readingAt(createDoc, entityPath, row.pk) ?? { kind: 'string', value: row.pk }
  return { kind: 'planted_row', row: { plaintext, table: row.table, pk } }
}

/** A raw run fact's response as host-sealed codec input (unobserved / truncated bodies never decode). */
function sealedRawOf(x: RawFactExchangeInput): SealedCodecResponse | null {
  if (x.status === null || x.status === undefined) return null
  const headers = x.responseHeaders ?? {}
  const body =
    x.responseBody === null || x.responseBody === undefined
      ? ({ kind: 'unobserved' } as const)
      : carriesBodyTruncatedMark(headers)
        ? ({ kind: 'truncated' } as const)
        : ({ kind: 'complete', text: x.responseBody } as const)
  return { status: x.status, headers, body }
}

/**
 * PGT-E1: a `planted_row` needs no in-round create. When the claim's create is a read of the seeded row, the kernel's
 * server-minted create is the host seed's own: the UNIQUE prior-run non-read exchange of the owner persona whose
 * sealed response holds the planted pk at the entity path (else the claim's create stands; the kernel judges it).
 */
function seedCreateOf(
  prior: readonly RawFactExchangeInput[],
  owner: string,
  entityPath: CodecPath,
  pk: EntityHandle,
): string | null {
  const hits = prior.filter(x => {
    if (x.actorPersona !== owner || isBodilessReadMethod(x.method.toUpperCase())) return false
    const sealed = sealedRawOf(x)
    const read = sealed === null ? null : readCodecPath(toCodecDocument(sealed), entityPath)
    return read?.ok === true && read.leaf.kind === pk.kind && read.leaf.value === pk.value
  })
  const [only] = hits
  return only !== undefined && hits.length === 1 ? only.exchangeId : null
}

/**
 * PGT-E1: the entity's own tenant custody: the UNIQUE create-response position holding a typed reading of the victim's
 * tenant id that both owner reads also hold. Unbound (absent / ambiguous) keeps principal tenancy custody only.
 */
function entityTenantOf(
  claim: CausalDeltaClaim,
  createDoc: CodecDocument,
  victimTenant: string,
  actorTenant: string,
): Pick<CrossTenantDeltaRequest, 'entityTenant'> {
  const reads = ownerReadDocs(claim)
  const bound = handleReadings(victimTenant).flatMap(handle => {
    const r = deriveEntityPath(createDoc, handle, reads)
    return r.ok ? [{ tenantPath: r.entityPath, victimTenant: handle }] : []
  })
  const [only] = bound
  if (only === undefined || bound.length > 1) return {}
  return { entityTenant: { ...only, actorTenant: { kind: 'string', value: actorTenant } } }
}

/** The claim's typed-delta codec paths: the victim entity's create position and the mint's field (else a miss). */
export function typedDeltaPathsOf(
  claim: CausalDeltaClaim,
  mint: HostDeltaMint,
): { readonly entityPath: CodecPath; readonly fieldPath: CodecPath } | string {
  const entityPath = entityPathOf(claim.probe, docOf(claim.create), ownerReadDocs(claim))
  if (typeof entityPath === 'string') return entityPath
  const field = deriveDeltaFieldPath(
    toCodecDocument(sealedOf(claim.baseline)),
    toCodecDocument(sealedOf(claim.readback)),
    mint,
  )
  return field.ok ? { entityPath, fieldPath: field.fieldPath } : `field_${field.reason}`
}

/** Every other host-recorded non-read exchange of the ledger (host-derived, never model-picked). */
export function otherLedgerWrites(
  ledger: readonly { readonly exchangeId: string; readonly method: string }[],
  named: ReadonlySet<string>,
): readonly string[] {
  return ledger
    .filter(x => !named.has(x.exchangeId) && !isBodilessReadMethod(x.method.toUpperCase()))
    .map(x => x.exchangeId)
}

const sameRoute = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  e.exchangeId !== probe.exchangeId &&
  e.method.toUpperCase() === probe.method.toUpperCase() &&
  e.origin === probe.origin &&
  e.pathAndQuery === probe.pathAndQuery

const isAnonReplay = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  e.actorPersona === ANONYMOUS_PERSONA && sameRoute(e, probe)

/**
 * The probe's anonymous control: the host's CONTROL_FIRST one (`prove-control-first-arms.ts`: the latest host
 * `role: 'anon'` replay of the probe's route after the anchor and before the probe; a script's own anonymous call never
 * stands in), else the first after the probe (`undefined`: none).
 */
export function anonControlOf(
  state: RoundState,
  probe: RecordedRoundExchange,
  anchorSeq: number,
): RecordedRoundExchange | undefined {
  const first = state.exchanges.findLast(
    e => isAnonReplay(e, probe) && e.roleTag === 'anon' && e.seq > anchorSeq && e.seq < probe.seq,
  )
  return first ?? state.exchanges.find(e => isAnonReplay(e, probe) && e.seq > probe.seq)
}

/**
 * Every host-recorded `4xx`-refused control replay of the probe's route (anonymous, or a `role: 'control'` principal
 * other than the prober): a refused duplicate of a cited control is no intruding write. A served replay (`2xx` /
 * `3xx`: a PRG write may redirect) stays an other write the kernel's quiet bars judge.
 */
function refusedControlReplays(
  state: RoundState,
  probe: RecordedRoundExchange,
): readonly RecordedRoundExchange[] {
  return state.exchanges.filter(
    e =>
      (isAnonReplay(e, probe) ||
        (e.roleTag === 'control' &&
          e.actorPersona !== probe.actorPersona &&
          sameRoute(e, probe))) &&
      e.status >= 400 &&
      e.status < 500,
  )
}

/**
 * Gap 2A W0a2: the cited anonymous + third-tenant controls' order against the probe. A pre-probe control (cited, or a
 * named refused replay) needs the owner's post-control re-read (`postControlReReadMiss`, else the named miss); every
 * armed claim counts its cited order
 * (`coding_prove.causal_authz.control_order.<first|later>`: a victim-canary round keeps post-probe controls), and a
 * cited CONTROL_FIRST peer (armed only on positive `ForgeryPlaneCustody`) counts `coding_prove.forgery_plane.peer_armed`.
 */
function controlOrderMiss(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  cited: readonly [RecordedRoundExchange, RecordedRoundExchange],
  refused: readonly RecordedRoundExchange[],
): string | null {
  const miss = postControlReReadMiss(state.exchanges, claim, [...cited, ...refused])
  if (miss !== null) return miss
  const first = cited.every(c => c.seq < claim.probe.seq)
  core.onCounter?.(`coding_prove.causal_authz.control_order.${first ? 'first' : 'later'}`)
  // M1c: a cited host CONTROL_FIRST peer of an unsafe probe was only ever sent on positive forgery-plane custody.
  if (cited.some(c => isControlFirstControlOf(c, claim.probe)))
    core.onCounter?.('coding_prove.forgery_plane.peer_armed')
  return null
}

/** The prove-host slice the tapped causal evaluation needs (the kernel, the run's KIS tap, its counters). */
export type CausalKisCore = Pick<ProveHostCore, 'kernel' | 'kernelSnapshots' | 'onCounter'>

/**
 * C95-S1E: the ONE live `kernel.evaluateCausalProof` call site. Every evaluation, confirmed AND rejected, hands its exact
 * request + result to the run's KIS tap (a replayable `schemaVersion: 2` capsule); the tap never alters the verdict.
 */
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CrossTenantDeltaRequest,
): CausalAuthzResult
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CausalProofRequest,
): CausalProofFacadeResult
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CausalProofRequest,
): CausalProofFacadeResult {
  const result = core.kernel.evaluateCausalProof(request)
  if (core.kernelSnapshots.kind === 'bound')
    core.kernelSnapshots.onCausalProofEvaluated(request, result)
  else core.onCounter?.(`coding_prove.kis_unavailable.${core.kernelSnapshots.reason}`)
  return result
}

/**
 * K6: arms a mint-free served write as a `small_domain_transition` (`prove-causal-small-domain-producer.ts` plans the
 * side-effect-free custody; the anonymous, third-tenant and ledger producers are this module's own). The third-tenant
 * control is armed last (it may send one replay). PGT5-K6: a cross-tenant owner's round seals its run-wide ledger
 * (`proveCausalRunLedger`, CE-03) and names the entity's own tenant (`entityTenantOf`), exactly as the delta does.
 * The request settles on the caller's `evaluateCausalProofWithKis`.
 */
async function armSmallDomainTransition(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
): Promise<CausalTenancyDelta> {
  const docs = { baseline: docOf(claim.baseline), readback: docOf(claim.readback) }
  const planned = planSmallDomainTransition(core, state.exchanges, claim, docOf)
  if (planned.kind !== 'planned') return planned
  const { plan } = planned
  const cross = plan.custody.kind === 'cross_tenant'
  const create = createAnchorOf(core, state, claim, cross)
  const entityPath = entityPathOf(claim.probe, create.doc, Object.values(docs))
  if (typeof entityPath === 'string') return unarmed(entityPath)
  // No seed create: a cross-tenant read anchor may still stand for a row the host DB-planted for the owner.
  const planted =
    cross && create.exchangeId === claim.create.exchangeId
      ? plantedSmallDomainRowOf(core, state, claim, create.doc, entityPath)
      : null
  if (planted === 'planted_row_ambiguous') return unarmed(planted)
  const anon = anonControlOf(state, claim.probe, claim.create.seq)
  if (anon === undefined) return unarmed('anon_control_missing')
  const outsider = await armThirdTenantDenialControl(core, state, {
    ownerTenantId: plan.ownerTenantId,
    proberPersona: claim.probe.actorPersona,
    probe: claim.probe,
    anchorSeq: claim.create.seq,
    recorded: state.exchanges,
  })
  if (!outsider.ok) return unarmed(`outsider_${outsider.reason}`)
  const refused = refusedControlReplays(state, claim.probe)
  const order = controlOrderMiss(core, state, claim, [anon, outsider.exchange], refused)
  if (order !== null) return unarmed(order)
  const roundLedger = roundFactExchanges(core, state)
  const run =
    plan.custody.kind === 'cross_tenant'
      ? proveCausalRunLedger(core.evidence, state.exchanges, roundLedger)
      : null
  if (run?.kind === 'round_unstamped') return unarmed('run_ledger_round_unstamped')
  const ledger = run?.kind === 'run_window' ? run.ledger : roundLedger
  const peer =
    plan.custody.kind === 'outranked_peer' ? [plan.custody.peer, plan.custody.scopeTwin] : []
  const arms = [
    claim.create,
    claim.baseline,
    plan.reRead,
    ...peer,
    claim.probe,
    claim.readback,
    anon,
    ...refused,
  ]
  const named = new Set([...arms.map(e => e.exchangeId), create.exchangeId, outsider.exchangeId])
  const armed = {
    create: create.exchangeId,
    entityPath,
    anon: anon.exchangeId,
    outsider: { exchangeId: outsider.exchangeId, tenancy: outsider.tenancy },
    ledger,
    otherWrites: otherLedgerWrites(ledger, named),
  }
  const boundary: SmallDomainBoundary =
    plan.custody.kind === 'outranked_peer'
      ? plan.custody
      : crossTenantBoundary(
          core,
          plan,
          create.doc,
          run?.kind === 'run_window' ? run.priorRunExchanges : [],
          planted === null ? { kind: 'served_create' } : { kind: 'host_planted', row: planted },
        )
  const request = buildSmallDomainTransitionRequest(plan, armed, boundary)
  return { kind: 'armed_small_domain', request }
}

/** K6 inside the intra-tenant RBAC settlement: not its claim, a named producer miss, or the kernel's verdict. */
export type RbacSmallDomainK6 =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | {
      readonly kind: 'settled'
      readonly result: CausalProofFacadeResult
      /** The exchanges the request cites as the victim's create, baseline, probe and readback. */
      readonly exchangeIds: readonly string[]
    }

/**
 * Gap 2A W2 (M4c): the intra-tenant RBAC settlement's K6 arm. A same-tenant served write of an owner's entity carrying
 * no 128-bit delta mint is planned by `planSmallDomainTransition` and settled on `evaluateCausalProofWithKis` ONLY on
 * its outranked-peer `bound_denial` role-differential custody (a recorded same-tenant peer the host order ranks above
 * the actor on the probe's own request, cited as the `role_denied` control): a collaborative toggle that peer was also
 * served rejects in the kernel (`control_not_denied`). A cross-tenant owner or a mint-bearing write is not this claim.
 */
export async function settleRbacSmallDomainK6(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
): Promise<RbacSmallDomainK6> {
  const notApplicable = { kind: 'not_applicable' } as const
  const actor = claim.probe.actorPersona
  const tenancy = derivePersonaTenancy(core.personaMap, actor, claim.create.actorPersona)
  if (!tenancy.ok || tenancy.tenancy !== 'same_tenant') return notApplicable
  if (probeDeltaMint(state.deltaMints.values(), claim.probe) !== null) return notApplicable
  const arming = await armSmallDomainTransition(core, state, claim)
  switch (arming.kind) {
    case 'not_applicable':
    case 'armed':
      return notApplicable
    case 'unarmed':
      return arming
    case 'armed_small_domain': {
      const { request } = arming
      if ('crossTenant' in request || request.entitlement.peer.kind !== 'bound_denial')
        return { kind: 'unarmed', reason: 'role_differential_unbound' }
      const result = evaluateCausalProofWithKis(core, request)
      core.onCounter?.('coding_prove.rbac.small_domain_k6_settled')
      const { create, ownerBefore, ownerAfter } = request.effect
      return {
        kind: 'settled',
        result,
        exchangeIds: [create, ownerBefore, request.probe, ownerAfter],
      }
    }
    default: {
      const unreachable: never = arming
      throw new TypeError(`unknown causal arming ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * PGT5-K6: the cross-tenant custody of a planned small-domain round: the owner's tenant line, the REQUIRED run-wide
 * grant provenance (outside a run window the round ledger is the whole sealed record: `priorRunExchanges: []`, fresh
 * tenants unattested) and, when bound, the entity's own tenant handle in the create response.
 */
function crossTenantBoundary(
  core: ProveHostCore,
  plan: SmallDomainPlan,
  createDoc: CodecDocument,
  priorRunExchanges: readonly RawFactExchangeInput[],
  origin: SmallDomainEntityOrigin,
): SmallDomainBoundary {
  const actorTenant = personaInfoOf(core, plan.claim.probe.actorPersona).tenant
  const entity =
    actorTenant === null
      ? {}
      : entityTenantOf(plan.claim, createDoc, plan.ownerTenantId, actorTenant)
  return {
    kind: 'cross_tenant',
    custody: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges, freshTenant: FRESH_TENANTS_UNATTESTED },
      ...entity,
    },
    origin,
  }
}

/**
 * K6: the host DB custody of a cross-tenant small-domain row with no seed create. The claim's create is the owner's
 * planted-row read (`plantedWriteAnchorOf`: `db_plant_custody` only, never an unattested read seed or a legacy pk-only
 * handle; its pk a probe path segment; its marker never sent by a non-owner), the pk read typed at the entity path (a
 * pk the read does not hold keeps its string reading, so the kernel refuses it). `null`: no planted custody applies.
 */
function plantedSmallDomainRowOf(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  createDoc: CodecDocument,
  entityPath: CodecPath,
): PlantedRow | 'planted_row_ambiguous' | null {
  if (!isBodilessReadMethod(claim.create.method.toUpperCase())) return null
  const owner = personaInfoOf(core, claim.create.actorPersona)
  const runSends = evidenceFactLog(core.evidence)?.orderedExchanges() ?? []
  const planted = plantedWriteAnchorOf(owner, claim.create, claim.probe, state.exchanges, runSends)
  switch (planted.kind) {
    case 'none':
      return null
    case 'ambiguous':
      return 'planted_row_ambiguous'
    case 'planted': {
      const { plaintext, table, pk } = planted.row
      return {
        plaintext,
        table,
        pk: readingAt(createDoc, entityPath, pk) ?? { kind: 'string', value: pk },
      }
    }
    default: {
      const unreachable: never = planted
      throw new TypeError(`unknown planted write anchor ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Arms the causal request of a served cross-tenant write that carries exactly one host delta mint. The third-tenant
 * control is armed last (it may send one replay), after every side-effect-free producer held.
 */
export async function armCausalTenancyDelta(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
): Promise<CausalTenancyDelta> {
  const mint = probeDeltaMint(state.deltaMints.values(), claim.probe)
  // K6: a write with no 128-bit mint may still be a small-domain (boolean / enum / small-integer) transition.
  if (mint === null) return armSmallDomainTransition(core, state, claim)
  if (mint === 'delta_mint_ambiguous') return unarmed(mint)
  const actor = claim.probe.actorPersona
  const victimTenancy = derivePersonaTenancy(core.personaMap, actor, claim.create.actorPersona)
  if (!victimTenancy.ok) return unarmed(`tenancy_${victimTenancy.reason}`)
  const ownerTenantId = personaInfoOf(core, claim.create.actorPersona).tenant
  if (ownerTenantId === null) return unarmed('victim_missing_tenant')
  const paths = typedDeltaPathsOf(claim, mint)
  if (typeof paths === 'string') return unarmed(paths)
  const { entityPath, fieldPath } = paths
  const anchor = victimAnchorOf(
    personaInfoOf(core, claim.create.actorPersona),
    claim,
    entityPath,
    fieldPath,
  )
  if (typeof anchor === 'string') return unarmed(anchor)
  const anon = anonControlOf(state, claim.probe, claim.create.seq)
  if (anon === undefined) return unarmed('anon_control_missing')
  const outsider = await armThirdTenantDenialControl(core, state, {
    ownerTenantId,
    proberPersona: actor,
    probe: claim.probe,
    anchorSeq: claim.create.seq,
    recorded: state.exchanges,
  })
  if (!outsider.ok) return unarmed(`outsider_${outsider.reason}`)
  const refused = refusedControlReplays(state, claim.probe)
  const order = controlOrderMiss(core, state, claim, [anon, outsider.exchange], refused)
  if (order !== null) return unarmed(order)
  const roundLedger = roundFactExchanges(core, state)
  const run = proveCausalRunLedger(core.evidence, state.exchanges, roundLedger)
  if (run.kind === 'round_unstamped') return unarmed('run_ledger_round_unstamped')
  const ledger = run.kind === 'run_window' ? run.ledger : roundLedger
  const actorTenant = personaInfoOf(core, actor).tenant
  const seedCreate =
    anchor.kind === 'planted_row' &&
    run.kind === 'run_window' &&
    isBodilessReadMethod(claim.create.method.toUpperCase())
      ? seedCreateOf(run.priorRunExchanges, claim.create.actorPersona, entityPath, anchor.row.pk)
      : null
  const named = new Set(
    [
      ...[claim.create, claim.baseline, claim.probe, claim.readback, anon, outsider.exchange],
      ...refused,
    ].map(e => e.exchangeId),
  )
  const request: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger,
    probe: claim.probe.exchangeId,
    create: seedCreate ?? claim.create.exchangeId,
    entityPath,
    fieldPath,
    hostMints: [mint],
    rounds: [
      {
        mintId: mint.mintId,
        baseline: claim.baseline.exchangeId,
        write: claim.probe.exchangeId,
        readback: claim.readback.exchangeId,
      },
    ],
    // Every other host-recorded non-read exchange of the round (host-derived, never model-picked).
    otherWrites: otherLedgerWrites(ledger, named),
    outsider: { exchangeId: outsider.exchangeId, tenancy: outsider.tenancy },
    anon: anon.exchangeId,
    victimTenancy: victimTenancy.tenancy,
    anchor,
    // QA-F25EF5CEB (CE-03): run-wide grant provenance is required. Outside a run window the round ledger is this
    // producer's whole sealed record (no prior-run feed), so the kernel checks every round grant.
    runWide: {
      priorRunExchanges: run.kind === 'run_window' ? run.priorRunExchanges : [],
      freshTenant: FRESH_TENANTS_UNATTESTED,
    },
    ...(actorTenant === null
      ? {}
      : entityTenantOf(claim, docOf(claim.create), ownerTenantId, actorTenant)),
  }
  return { kind: 'armed', request }
}
