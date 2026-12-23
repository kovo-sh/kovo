/**
 * The Tier 2 Judged pass's lead -> snapshot source.
 *
 * - A kernel-reject lead names its persisted sealed capsule (`kisSnapshotId`, plus alternate witness ids): it is
 *   hydrated lazily over one pass-scoped `kis_exchanges` reader.
 * - An `explore_unproved` lead seals no capsule: its in-memory snapshot is built strictly from the raw host-recorded
 *   broker rows it cites (`lead.exchangeIds`: the served probe first, then the recorded 401/403 witnesses of the
 *   probe's own operation; a cited exchange of any other operation is left out, since a sibling refusal reaches the
 *   case file only through the run's denial index, with its object relation), with each body resolved through the one
 *   hash-verified sealed-body resolver. A body that cannot be verified rides as its clipped preview under the broker cut mark (the wire gate then refuses it). No model claim, label or prior
 *   judgment enters the capsule (raw wire facts only); the host wire gate (`checkTier2WireGate`) decides whether it
 *   can reach the attorney at all.
 * No kernel judged an `explore_unproved` read, so its capsule carries the run's own host-attested pollution as its reason
 * code (`runPollutionOf`): a sealed attempt rejected on a grant / role change, or a persona of the capsule whose recorded
 * 403 / 2xx answers flipped across a served write. The wire gate then abstains.
 * An unreadable capsule or a missing cited exchange resolves `null`: that lead stays Tier 3 Suspected.
 */
import { BROKER_CUT_MARK_HEADER } from '../core/http/stream-horizon.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { KisExchangeReader } from '../store.ts'
import { tryParseJson } from '../verify/coding-prove/support/json-leaves.ts'
import { alternateWitnessIdsOf } from '../verify/policy-corroboration/attorney-runner.ts'
import {
  authorityPollutionOf,
  PERSONA_AUTHORITY_CHANGED,
  personasWithChangedAuthority,
  RUN_CAPSULE_UNREADABLE,
} from '../verify/policy-corroboration/state-pollution.ts'
import { isSameOperation } from '../verify/policy-corroboration/wire-facts.ts'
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
  /** Every witness of a KIS-bound lead, its own first; `null` when it has none or any cannot be read back. */
  readonly witnessesOf: (
    lead: StoredVerificationLead,
  ) => readonly [KernelInputSnapshotV1, ...KernelInputSnapshotV1[]] | null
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
 * The in-memory capsule of an `explore_unproved` lead: the served probe (`exchangeIds[0]`) plus every cited 401/403
 * witness of the probe's own operation as a `controls` fact. `null` when any cited exchange is missing or unparsable (fail closed).
 */
function exploreUnprovedSnapshotOf(
  lead: StoredVerificationLead,
  readExchange: (id: string) => StoredExchange | null,
  personaOf: (handle: string) => KisPersona,
  runPollutionOf: (handles: readonly string[]) => string | null,
): KernelInputSnapshotV1 | null {
  const [probeId, ...witnessIds] = lead.exchangeIds
  if (probeId === undefined) return null
  const facts: KisFact[] = []
  for (const id of [probeId, ...witnessIds]) {
    const row = readExchange(id)
    const fact = row === null ? null : factOfExchange(row)
    if (fact === null) return null
    if (facts.length === 0 || isSameOperation(fact, facts[0]!, null)) facts.push(fact)
  }
  const handles = [
    ...new Set(facts.flatMap(f => (f.actorPersona === null ? [] : [f.actorPersona]))),
  ]
  const reasonCode = runPollutionOf(handles)
  return {
    schemaVersion: 1,
    oracle: EXPLORE_UNPROVED,
    opId: null,
    outcome: 'rejected',
    reasonCode,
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
      reasonCode,
      rejectedBy: null,
      reason: 'explore_unproved: no prove round sealed this operation',
    },
  }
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
  // The run's host-attested authority pollution, read once on first explore use.
  let pollution: { readonly code: string | null; readonly changed: ReadonlySet<string> } | null =
    null
  const sealedPollution = (): string | null => {
    for (const row of storage.listKernelInputSnapshots(runId)) {
      reader ??= storage.createKisExchangeReader(runId)
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      const code = read.ok ? authorityPollutionOf(read.snapshot) : RUN_CAPSULE_UNREADABLE
      if (code !== null) return code
    }
    return null
  }
  const runPollutionOf = (handles: readonly string[]): string | null => {
    pollution ??= {
      code: sealedPollution(),
      changed: personasWithChangedAuthority(storage.findingsRepo.listRunBrokerOriginRows(runId)),
    }
    if (pollution.code !== null) return pollution.code
    return handles.some(h => pollution?.changed.has(h)) ? PERSONA_AUTHORITY_CHANGED : null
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
    return read.ok ? read.snapshot : null
  }
  return {
    snapshotOf: lead => {
      if (lead.kisSnapshotId !== null) return sealedSnapshotOf(lead.kisSnapshotId)
      return lead.admitClass === EXPLORE_UNPROVED
        ? exploreUnprovedSnapshotOf(lead, readExchange, personaOf, runPollutionOf)
        : null
    },
    witnessesOf: lead => {
      if (lead.kisSnapshotId === null) return null
      const own = sealedSnapshotOf(lead.kisSnapshotId)
      if (own === null) return null
      const alternates = alternateWitnessIdsOf(lead).map(sealedSnapshotOf)
      const readable = alternates.filter(s => s !== null)
      return readable.length === alternates.length ? [own, ...readable] : null
    },
    dispose: () => {
      reader?.dispose()
      json = null
      recorded = null
      pollution = null
    },
  }
}
