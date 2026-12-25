/**
 * The Tier 2 Judged pass's lead -> snapshot source.
 *
 * - A kernel-reject lead names its persisted sealed capsule (`kisSnapshotId`, plus alternate witness ids): it is
 *   hydrated lazily over one pass-scoped `kis_exchanges` reader.
 * - An `explore_unproved` lead seals no capsule: its in-memory snapshot is built strictly from the raw host-recorded
 *   broker rows it cites (`lead.exchangeIds`: the served probe first, then the recorded refusals of the
 *   probe's own operation; a cited exchange of any other operation is left out, since a sibling refusal reaches the
 *   case file only through the run's denial index, with its object relation), with each body resolved through the one
 *   hash-verified sealed-body resolver. A body that cannot be verified rides as its clipped preview under the broker cut mark (the thin wire then shows no disclosure). No model claim, label or prior
 *   judgment enters the capsule (raw wire facts only); the thin wire (`thinWireEffectOf`) decides whether it
 *   can reach the attorney at all.
 * No kernel judged an `explore_unproved` read, so its capsule carries the run's own host-attested pollution as its reason
 * code (`underRunPollution`): a sealed attempt carrying a grant / role change that is not provably sent after the cited
 * reads (`authorityTaintReaches`), or an authority flip (`authorityFlipReader`) of a capsule persona on its resource;
 * a capsule whose exchanges all ran on one lab fork (their broker rows' `forkId`) takes that fork's flips alone. A
 * sealed capsule, whatever stage rejected it, takes the same flip scan over its probe and restricting peers, and its own
 * grant-window scan at the thin wire, which then keeps it out of Tier 2.
 * An unreadable capsule or a missing cited exchange resolves `null`: that lead stays an internal investigation lead.
 */
import { assertNever } from '../../shared/run-status.ts'
import { BROKER_CUT_MARK_HEADER } from '../core/http/stream-horizon.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { KisExchangeReader } from '../store.ts'
import { tryParseJson } from '../verify/coding-prove/support/json-leaves.ts'
import { alternateWitnessIdsOf } from '../verify/policy-corroboration/attorney-runner.ts'
import {
  authorityFlipReader,
  authorityTaintReaches,
  RUN_CAPSULE_UNREADABLE,
  sealedAuthorityTaintOf,
  statePollutionOf,
  withAuthorityFlip,
  type AuthorityFlipReach,
  type SealedAuthorityTaint,
} from '../verify/policy-corroboration/state-pollution.ts'
import {
  isSameOperation,
  restrictingPeerDenials,
} from '../verify/policy-corroboration/wire-facts.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  type KisPersona,
} from '../verify/replay/kernel-input-snapshot.ts'
import type { RunSession } from './run-session.ts'

type SessionStorage = RunSession['graph']['storage']
type StoredExchange = ReturnType<SessionStorage['getExchange']>

/** The store reads the source needs (the run session's storage satisfies it). */
export type LeadSnapshotStore = Pick<
  SessionStorage,
  'listKernelInputSnapshots' | 'createKisExchangeReader' | 'getExchange' | 'findingsRepo'
>

/** The pass's lead -> sealed snapshot source; `dispose` releases its exchange reader once the pass ends. */
export interface LeadSnapshotSource {
  readonly snapshotOf: (lead: StoredVerificationLead) => KernelInputSnapshotV1 | null
  /** Probes read so far that a flip reached only across universes, so their capsule kept its own verdict. */
  readonly forkScoped: () => number
  readonly dispose: () => void
}

export interface LeadSnapshotSourceInput {
  readonly storage: LeadSnapshotStore
  readonly runId: string
  readonly leads: readonly StoredVerificationLead[]
  /** Host-configured persona facts (`privilege`, `tenantRef`) by handle; never model-authored. */
  readonly personas: RunSession['personas']
}

const EXPLORE_UNPROVED = 'explore_unproved'

/** One stored broker row as a kernel-shaped wire fact (raw host facts only; unverifiable body => cut-marked). */
function factOfExchange(x: StoredExchange): KisFact | null {
  if (!URL.canParse(x.pathAndQuery, x.origin)) return null
  const url = new URL(x.pathAndQuery, x.origin)
  const query = Object.fromEntries(url.searchParams)
  const sealed = x.sealedBody
  const complete = sealed.kind === 'complete'
  const body = sealed.kind === 'complete' ? sealed.text : sealed.preview.clippedText
  const json = complete ? tryParseJson(body) : undefined
  const handle = x.personaHandle === null || x.personaHandle === '' ? null : x.personaHandle
  return {
    exchangeId: x.id,
    seq: null,
    origin: x.origin,
    method: x.method.toUpperCase(),
    path: url.pathname,
    ...(Object.keys(query).length > 0 ? { query } : {}),
    requestHeaders: x.reqHeaders,
    status: x.status,
    responseHeaders: complete ? x.respHeaders : { ...x.respHeaders, [BROKER_CUT_MARK_HEADER]: '1' },
    ...(body === '' ? {} : { responseBody: body }),
    // A bracketed JSON body rides decoded too, so leaf projection reads its JSON leaves (`{}` / `[]` project none).
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: handle,
    actorTenant: null,
    isAnonymous: handle === null,
  }
}

/**
 * The in-memory capsule of an `explore_unproved` lead: the served probe (`exchangeIds[0]`) plus every cited refusal
 * of the probe's own operation as a `controls` fact. Its `opId` is the protocol operation the intake keyed the lead by (a
 * label only: no retained request body is read as evidence). `null` when any cited exchange is missing or unparsable (fail closed).
 */
function exploreUnprovedSnapshotOf(
  lead: StoredVerificationLead,
  readExchange: (id: string) => StoredExchange | null,
  personaOf: (handle: string) => KisPersona,
  underRunPollution: (explore: KernelInputSnapshotV1) => KernelInputSnapshotV1,
): KernelInputSnapshotV1 | null {
  const [probeId, ...witnessIds] = lead.exchangeIds
  if (probeId === undefined) return null
  const opId = splitOperationSuffix(lead.operationKey).opId || null
  const facts: KisFact[] = []
  for (const id of [probeId, ...witnessIds]) {
    const row = readExchange(id)
    const fact = row === null ? null : factOfExchange(row)
    if (fact === null) return null
    if (facts.length === 0 || isSameOperation(fact, facts[0]!, opId)) facts.push(fact)
  }
  const handles = [
    ...new Set(facts.flatMap(f => (f.actorPersona === null ? [] : [f.actorPersona]))),
  ]
  return underRunPollution({
    schemaVersion: 1,
    oracle: EXPLORE_UNPROVED,
    opId,
    outcome: 'rejected',
    reasonCode: null,
    failedStage: null,
    facts,
    personas: handles.map(personaOf),
    claims: {
      probe: probeId,
      anchor: null,
      anonControls: [],
      controls: facts.slice(1).map(f => f.exchangeId),
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: null,
      rejectedBy: null,
      reason: 'explore_unproved: no prove round sealed this operation',
    },
  })
}

/**
 * Lazily hydrates ONLY the passed leads' snapshots (an unreferenced run capsule is never decoded), on demand inside the
 * pass (so a store fault settles `failed`), over one pass-scoped exchange reader.
 */
export function leadSnapshotSource(input: LeadSnapshotSourceInput): LeadSnapshotSource {
  const { storage, runId } = input
  const wanted = new Set(
    input.leads.flatMap(l =>
      l.kisSnapshotId === null ? [] : [l.kisSnapshotId, ...alternateWitnessIdsOf(l)],
    ),
  )
  let json: Map<string, string> | null = null
  let reader: KisExchangeReader | null = null
  const personaOf = (handle: string): KisPersona => {
    const p = input.personas.get(handle)
    return { handle, role: p?.privilege ?? null, tenantRef: p?.tenantRef ?? null }
  }
  // The run's recorded exchange ids, read once on first explore use: an uncited / absent id resolves `null` (the lead
  // stays Tier 3), while a genuine store fault from `getExchange` still propagates (the pass settles `failed`).
  let recorded: ReadonlySet<string> | null = null
  // The run's authority flips (every lead) and its sealed attempts' own authority taints (explore leads), each read once.
  let flipsReaching: ((facts: readonly KisFact[]) => AuthorityFlipReach) | null = null
  const forkScoped = new Set<string>()
  let sealedTaints: readonly SealedAuthorityTaint[] | null = null
  const readSealedTaints = (): SealedAuthorityTaint[] =>
    storage.listKernelInputSnapshots(runId).flatMap(row => {
      reader ??= storage.createKisExchangeReader(runId)
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      const taint: SealedAuthorityTaint | null = read.ok
        ? sealedAuthorityTaintOf(read.snapshot)
        : { kind: 'run_wide', code: RUN_CAPSULE_UNREADABLE }
      return taint === null ? [] : [taint]
    })
  const underFlips = (
    snapshot: KernelInputSnapshotV1,
    facts: readonly KisFact[],
  ): KernelInputSnapshotV1 => {
    flipsReaching ??= authorityFlipReader(storage.findingsRepo.listRunBrokerOriginRows(runId))
    const reach = flipsReaching(facts)
    switch (reach.kind) {
      case 'flipped':
        return withAuthorityFlip(snapshot, reach.flip)
      case 'other_universe':
        forkScoped.add(snapshot.claims.probe)
        return snapshot
      case 'none':
        return snapshot
      default:
        return assertNever(reach)
    }
  }
  const underRunPollution = (explore: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
    sealedTaints ??= readSealedTaints()
    const taint = sealedTaints.find(t => authorityTaintReaches(t, explore))
    if (taint === undefined) return underFlips(explore, explore.facts)
    const reasonCode = taint.code
    return { ...explore, reasonCode, verdict: { ...explore.verdict, reasonCode } }
  }
  /** The sealed capsule, its reason code replaced by the run flip that reaches its probe or a credited peer denial. */
  const scanned = (snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 => {
    const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
    if (probe === undefined || statePollutionOf(snapshot) !== null) return snapshot
    return underFlips(snapshot, [probe, ...restrictingPeerDenials(snapshot, probe)])
  }
  const readExchange = (id: string): StoredExchange | null => {
    recorded ??= new Set(storage.findingsRepo.listRunBrokerOriginRows(runId).map(r => r.id))
    return recorded.has(id) ? storage.getExchange(runId, id) : null
  }
  const sealedSnapshotOf = (kisSnapshotId: string): KernelInputSnapshotV1 | null => {
    json ??= new Map(
      storage
        .listKernelInputSnapshots(runId)
        .filter(row => wanted.has(row.id))
        .map(row => [row.id, row.snapshotJson]),
    )
    const snapshotJson = json.get(kisSnapshotId)
    if (snapshotJson === undefined) return null
    reader ??= storage.createKisExchangeReader(runId)
    const read = readKernelInputSnapshot(snapshotJson, reader.read)
    return read.ok ? scanned(read.snapshot) : null
  }
  return {
    snapshotOf: lead => {
      if (lead.kisSnapshotId !== null) return sealedSnapshotOf(lead.kisSnapshotId)
      return lead.admitClass === EXPLORE_UNPROVED
        ? exploreUnprovedSnapshotOf(lead, readExchange, personaOf, underRunPollution)
        : null
    },
    forkScoped: () => forkScoped.size,
    dispose: () => {
      reader?.dispose()
      json = null
      recorded = null
      flipsReaching = null
      sealedTaints = null
    },
  }
}
