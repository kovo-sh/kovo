/**
 * DJ6-S1 split of `tenancy-graph-binding.ts`: ONE sealed view of a tenancy evaluation's fact graph as the k2
 * object-binding ledger. Every pooled canary exchange becomes one sealed `BindingExchange` row (host custody principal,
 * credential fingerprint, broker generation, sealed address request); the prior-run grants seal as their own timeline;
 * the probe's claimed effect and PRG claim are read off the same rows. Any unsealable row, or an absent probe / mint,
 * leaves the run `null` (fail closed): no reader of a partial ledger exists.
 *
 * k2 module: every k3 oracle primitive arrives through the required `TranscriptSealPort`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { freezeJarLineage } from '../../core/ports/kernel-host-ports.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { hostTenantHandle, objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import type { AddressRequest } from './object-address-planes.ts'
import type { ObjectBindingLegsCase, PriorRunExchange } from './object-binding-legs.ts'
import type { PrgClaim } from './object-binding-prg-legs.ts'
import { sealedResponseHeaderValues } from './object-binding-types.ts'
import type { BindingExchange, EffectClaim } from './object-binding-types.ts'
import { admitsSeedCanary } from './formatted-canary-custody.ts'
import type { HostCanaryMintRecord, TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-types.ts'
import { normStr } from './tenant-identity.ts'
import { isStaleGenerationEvidence } from './tenancy-window-soundness.ts'

/** The canary's sealed-transcript primitives (`tenancy-location-id.ts`; every member required). */
export interface TranscriptSealPort {
  /** The sealed evidence view over the graph's exchanges (`null` = the seal refused the transcript). */
  readonly sealFactTranscript: (fs: readonly FactExchange[]) => EvidenceView | null
  /** The exchange's host custody principal (`null` = credential-free). */
  readonly factPrincipalKey: (f: FactExchange) => PrincipalCustodyKey | null
  /** The exchange's sealed address request in view `v`. */
  readonly sealedAddressRequest: (v: EvidenceView, f: FactExchange) => AddressRequest
}

/** The canary input fields the sealed PRG run reads (every exchange the canary pools, plus the PRG claim). */
export type PrgRunInput = Pick<
  TenancyCanaryInput,
  | 'mode'
  | 'victimCanary'
  | 'mutationCanary'
  | 'hostMintLedger'
  | 'victimSetupExchange'
  | 'attackerBaselineExchange'
  | 'beforeReadExchange'
  | 'probeExchange'
  | 'afterReadExchange'
  | 'controlExchanges'
  | 'anonExchanges'
  | 'transcript'
>

/** Every canary exchange a sealed run pools for host custody (setup, probe, readbacks, controls, anonymous replays). */
export function runPool(input: PrgRunInput): readonly TenancyCanaryExchange[] {
  const opt = (x: TenancyCanaryExchange | undefined) => (x === undefined ? [] : [x])
  return [
    ...opt(input.victimSetupExchange),
    input.probeExchange,
    ...opt(input.attackerBaselineExchange),
    ...opt(input.beforeReadExchange),
    ...opt(input.afterReadExchange),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]
}

/** `f` as one sealed graph ledger row of view `v` (`null` = the seal refused it: unobservable). */
function bindingExchange(
  v: EvidenceView,
  f: FactExchange,
  custody: PoolCustody,
  seal: TranscriptSealPort,
): BindingExchange | null {
  const ref = v.ref(f.exchangeId)
  if ('kind' in ref) return null
  const current = custody.current.get(f.exchangeId) === true
  const lineage = custody.lineages.get(f.exchangeId)
  return {
    ref,
    principal: seal.factPrincipalKey(f),
    credentialFingerprint: custody.fingerprints.get(f.exchangeId) ?? null,
    tenant: hostTenantHandle(f.tenant),
    roleTier: f.role === null ? { kind: 'absent' } : { kind: 'host_attested', tier: f.role },
    origin: f.origin,
    request: seal.sealedAddressRequest(v, f),
    generation: current ? 'current' : 'superseded',
    responseHeaderValues: sealedResponseHeaderValues(v, ref, Object.keys(f.responseHeaders)),
    ...(current && lineage?.kind === 'attested' ? { jarLineage: lineage } : {}),
  }
}

/** The pooled exchanges' host custody by fact id: credential fingerprint and broker generation. */
interface PoolCustody {
  /** A blank fingerprint is unrecorded; a transcript repeat wins (it is later). */
  readonly fingerprints: ReadonlyMap<string, string | null>
  /** `true`: every pooled exchange of the fact id carries no `evidenceInvalid` tag (no pool match: superseded). */
  readonly current: ReadonlyMap<string, boolean>
  /**
   * DJ-RCP S1: the sealed session-jar lineage (`freezeJarLineage`) by fact id; pooled repeats that disagree on it read
   * `unattested: conflicting_repeat` (never the later one).
   */
  readonly lineages: ReadonlyMap<string, Readonly<JarLineage>>
}

const CONFLICTING_REPEAT: Readonly<JarLineage> = Object.freeze({
  kind: 'unattested',
  reason: 'conflicting_repeat',
})

function poolCustody(pool: readonly TenancyCanaryExchange[]): PoolCustody {
  const fingerprints = new Map<string, string | null>()
  const current = new Map<string, boolean>()
  const lineages = new Map<string, Readonly<JarLineage>>()
  for (const x of pool) {
    const id = oracleFactId(x)
    fingerprints.set(id, x.credentialFingerprint?.trim() || null)
    current.set(id, current.get(id) !== false && !isStaleGenerationEvidence(x))
    const lineage = freezeJarLineage(x.jarLineage)
    const had = lineages.get(id)
    lineages.set(
      id,
      had === undefined || JSON.stringify(had) === JSON.stringify(lineage)
        ? lineage
        : CONFLICTING_REPEAT,
    )
  }
  return { fingerprints, current, lineages }
}

/**
 * The prior-run grants as their own sealed view (`ObjectBindingLegsCase.priorRun`): `none` without grants;
 * `unsealable` when the seal refuses the timeline, a grant never entered its fact graph, or a row cannot be sealed.
 */
function priorRunView(
  prior: EvidenceFactGraph,
  grants: readonly TenancyCanaryExchange[],
  seal: TranscriptSealPort,
): ObjectBindingLegsCase['priorRun'] {
  if (grants.length === 0 && prior.exchanges.length === 0) return { kind: 'none' }
  if (grants.some(x => !prior.exchangesById.has(oracleFactId(x)))) return { kind: 'unsealable' }
  const view = seal.sealFactTranscript(prior.exchanges.map(f => ({ ...f, status: f.status ?? 0 })))
  if (view === null) return { kind: 'unsealable' }
  const custody = poolCustody(grants)
  const ledger: PriorRunExchange[] = []
  for (const f of prior.exchanges) {
    const row = bindingExchange(view, f, custody, seal)
    if (row === null) return { kind: 'unsealable' }
    const body = view.rawBodyText(row.ref, 'response')
    const lossy =
      'kind' in body && body.suffix === 'pre_parsed_lossy' && f.responseJson !== undefined
    ledger.push({
      row,
      preParsed: lossy ? { kind: 'json', value: f.responseJson } : { kind: 'none' },
    })
  }
  return { kind: 'sealed', view, ledger }
}

/** The probe's claimed effect on the node, with its owner-side readbacks (`null` = no graph effect claim). */
function effectClaim(
  input: TenancyCanaryInput,
  ref: (x: TenancyCanaryExchange | undefined) => BindingExchange['ref'] | null,
): EffectClaim | null {
  const before = ref(input.beforeReadExchange),
    after = ref(input.afterReadExchange)
  switch (input.mode) {
    case 'read':
      return { kind: 'read' }
    case 'write':
      return after === null || !input.mutationCanary
        ? null
        : { kind: 'write', mutationCanary: input.mutationCanary, ownerAfter: after }
    case 'delete':
      return before === null || after === null
        ? null
        : { kind: 'delete', ownerBefore: before, ownerAfter: after }
    default:
      return null
  }
}

/** The fact id of each host exchange id the binding ledger may cite (`null`: two facts share it, ambiguous). */
export function factIdsByHostId(
  exchanges: readonly TenancyCanaryExchange[],
): ReadonlyMap<string, string | null> {
  const out = new Map<string, string | null>()
  for (const x of exchanges) {
    const id = oracleFactId(x)
    const had = out.get(x.exchangeId)
    out.set(x.exchangeId, had === undefined || had === id ? id : null)
  }
  return out
}

/**
 * P38: the PRG leg's second-create witness tokens (`PrgWitnessCustody`): every host-minted `victim_seed` canary other
 * than the victim canary that the victim canary's own owner persona and tenant minted and that clears the seed entropy
 * bar ({@link admitsSeedCanary}). A value the ledger also records under another purpose, owner or tenant is ambiguous
 * custody and never a witness; no victim seed record (a baseline-id read) admits none. Pre-birth custody is the PRG
 * leg's: on the sealed ledger, only the owner's one witness create sends the token before every other sighting of it.
 */
export function prgWitnessCanaries(input: PrgRunInput): readonly string[] {
  const ledger = input.hostMintLedger
  const own = ledger.find(m => m.canary === input.victimCanary && m.purpose === 'victim_seed')
  if (own === undefined) return []
  const persona = normStr(own.ownerPersona),
    tenant = normStr(own.ownerTenant)
  const owned = (m: HostCanaryMintRecord): boolean =>
    m.purpose === 'victim_seed' &&
    normStr(m.ownerPersona) === persona &&
    normStr(m.ownerTenant) === tenant
  const witness = (m: HostCanaryMintRecord): boolean =>
    m.canary !== input.victimCanary &&
    admitsSeedCanary(m.canary, m) &&
    ledger.every(o => o.canary !== m.canary || owned(o))
  return [...new Set(ledger.filter(m => owned(m) && witness(m)).map(m => m.canary))]
}

/** The PRG claim of the probe over sealed ledger rows (`ref`: the row of one canary exchange, `null` = absent). */
export function prgClaimOf(
  input: PrgRunInput,
  row: (x: TenancyCanaryExchange | undefined) => BindingExchange | null,
): PrgClaim {
  const witnessCanaries = prgWitnessCanaries(input)
  switch (input.mode) {
    case 'read':
      return { kind: 'read', baseline: row(input.attackerBaselineExchange), witnessCanaries }
    case 'write':
      return {
        kind: 'write',
        ownerBefore: row(input.beforeReadExchange),
        ownerAfter: row(input.afterReadExchange),
        mutationCanary: input.mutationCanary ?? null,
        witnessCanaries,
      }
    default:
      return { kind: 'delete', ownerBefore: row(input.beforeReadExchange), witnessCanaries }
  }
}

/** One evaluation's sealed graph inputs: the bound-object selector case, its effect claim, and the ledger readers. */
export interface VictimLegsInputs {
  readonly legs: ObjectBindingLegsCase
  readonly effect: EffectClaim
  readonly mintRow: BindingExchange
  readonly pool: readonly TenancyCanaryExchange[]
  readonly rowOfFact: (factId: string) => BindingExchange | null
}

/** ONE sealed view of the graph's facts with the probe and mint rows (`null`: unsealable, or the probe / mint absent). */
export interface SealedRun {
  readonly view: EvidenceView
  readonly ledger: readonly BindingExchange[]
  readonly owner: PrincipalCustodyKey
  readonly probeRow: BindingExchange
  readonly mintRow: BindingExchange
  readonly pool: readonly TenancyCanaryExchange[]
  readonly refOf: (factId: string) => BindingExchange['ref'] | null
  readonly rowOfFact: (factId: string) => BindingExchange | null
  readonly row: (x: TenancyCanaryExchange | undefined) => BindingExchange | null
}

export function sealedRun(
  graph: EvidenceFactGraph,
  input: PrgRunInput,
  mintKey: string,
  pending: readonly TenancyCanaryExchange[],
  seal: TranscriptSealPort,
): SealedRun | null {
  const view = seal.sealFactTranscript(graph.exchanges.map(f => ({ ...f, status: f.status ?? 0 })))
  const mint = graph.exchangesById.get(mintKey)
  const owner = mint ? seal.factPrincipalKey(mint) : null
  if (view === null || mint === undefined || owner === null) return null
  const pool = [...pending, ...(input.transcript ?? [])]
  const custody = poolCustody(pool)
  const rows = graph.exchanges.map(f => bindingExchange(view, f, custody, seal))
  const ledger = rows.filter((r): r is BindingExchange => r !== null)
  const refOf = (id: string) => ledger.find(r => r.ref === view.ref(id))?.ref ?? null
  const rowOfFact = (id: string) => {
    const ref = refOf(id)
    return ref === null ? null : (ledger.find(x => x.ref === ref) ?? null)
  }
  const row = (x: TenancyCanaryExchange | undefined) =>
    x === undefined ? null : rowOfFact(oracleFactId(x))
  const probeRow = row(input.probeExchange)
  const mintRow = rowOfFact(mintKey)
  if (ledger.length !== rows.length || probeRow === null || mintRow === null) return null
  return { view, ledger, owner, probeRow, mintRow, pool, refOf, rowOfFact, row }
}

/**
 * The bound-object selector case of node `victimId` minted at fact `mintKey`, over ONE sealed view of the graph's facts
 * (`null`: the seal refused the transcript, an exchange is unsealable, or the probe / mint / effect claim is absent).
 */
export function victimLegsInputs(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  anchor: TenancyCanaryExchange,
  mintKey: string,
  pending: readonly TenancyCanaryExchange[],
  victimId: string,
  seal: TranscriptSealPort,
  priorRun: EvidenceFactGraph,
): VictimLegsInputs | null {
  const mintedId = objectBindingKey(victimPrivateObjectHandle(victimId))
  const run = mintedId === null ? null : sealedRun(graph, input, mintKey, pending, seal)
  if (run === null || mintedId === null) return null
  const { view, ledger, owner, probeRow, mintRow, pool, refOf, rowOfFact } = run
  const effect = effectClaim(input, x => (x === undefined ? null : refOf(oracleFactId(x))))
  const anchorRow = run.row(anchor)
  if (effect === null) return null
  const hostIds = factIdsByHostId(pool)
  const legs: ObjectBindingLegsCase = {
    view,
    ledger,
    probe: probeRow,
    owner,
    node: mintedId,
    nodeMint: mintRow,
    shows: anchorRow === null || anchorRow === mintRow ? [mintRow] : [anchorRow, mintRow],
    canary: input.victimCanary,
    bindingLedger:
      input.bindingLedger === undefined
        ? { kind: 'absent' }
        : { kind: 'sealed', ledger: input.bindingLedger },
    refOf: id => {
      const fact = hostIds.get(id)
      return fact === undefined || fact === null ? null : refOf(fact)
    },
    priorRun: priorRunView(priorRun, input.priorRunGrants ?? [], seal),
    prg: prgClaimOf(input, run.row),
  }
  return { legs, effect, mintRow, pool, rowOfFact }
}
