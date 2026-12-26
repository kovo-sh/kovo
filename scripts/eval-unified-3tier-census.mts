#!/usr/bin/env node
/**
 * Wave-0 Step 0 census (`$0`, offline, read-only): partition every blocked Critical / High recorded trace into exactly
 * one of four buckets, and compute the Gate G0 go / no-go flag.
 *
 *   T1_already_fixed                     a sealed capsule of the operation replays `confirmed` on the current kernel;
 *   T1_host_bug                          the recorded wire carries BOTH the effect and a restriction fact (a peer of
 *                                        equal or higher rank refused the same object, or a foreign tenant owns it), so
 *                                        Tier 1 could have proved it: the loss is host choreography;
 *   T1_wire_unprovable_effect_observed   the effect is on the wire, no restriction fact is (a Tier 2 candidate);
 *   T1_wire_unprovable_unobserved        no recorded effect (a bare 2xx write counts here), or a hard veto applies (the
 *                                        object is public, or the run polluted the state), so Tier 2 cannot use it.
 *
 * Ground truth is the operator's manifest (which operation is a real flaw, and which persona attacks it): the census
 * never guesses either. Wire facts come from the run store: the operation's sealed capsules, plus a reconstruction from
 * the retained `broker_exchanges` for every round that sealed none (`no_capsule`). The strongest witness decides a trace.
 *
 * Effect (`recordedEffectOf`), read off host-recorded exchanges only:
 *   - `state_delta`: ONE reader's whole readback of the written path (or a parent path) differs across the write, no
 *     other served write to that path sits between the two reads, and the change is attributable: a DELETE whose target
 *     is then 404 / 410, a changed leaf holding a value the write sent, or a changed leaf two earlier reads agreed on;
 *   - `disclosure`: a served read whose whole body decodes to leaves and carries no mint of the actor's own;
 *   - `served_only` / `absent`: anything else. A silent no-op `200` is `served_only`, never an effect.
 *
 * Manifest (`census-manifest.json`; `run` is a run data dir holding `kovo.sqlite`, relative to the traces dir):
 *   { "schema": "kovo.unified-3tier-census-manifest/v1",
 *     "traces": [{ "id", "run", "runId"?, "severity": "critical" | "high", "operation": "DELETE /items/:id", "actor" }] }
 *
 * `--nonauthz-t2-census --runs <dir>` is the other census of this script: one row per baseline non-AuthZ gauntlet cell of
 * recorded live gauntlet runs (`lib/flash-gauntlet/nonauthz-t2-census.mts`). It needs no manifest: the cases are the
 * ground truth.
 *
 * Exit: 0 census complete (the G0 flag is data), 1 a non-AuthZ census with unrecorded cells (every one is listed), 2
 * usage / unreadable input (a partial trace census is never printed).
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { isUnauthenticatedPersonaId } from '../src/server/core/auth/unauthenticated-persona.ts'
import {
  nonAuthzT2Table,
  runNonAuthzT2Census,
} from './lib/flash-gauntlet/nonauthz-t2-census.mts'
import { carriesBrokerCutMark } from '../src/server/core/http/stream-horizon.ts'
import {
  canonicalizeLeadOperationKey,
  canonicalLeadOperationKey,
  leadOperationKeyCovers,
  splitLeadOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { ownWitnessRefOf } from '../src/lead.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { readRunEvidence } from '../src/server/orchestration/run-evidence.ts'
import { splitOperationSuffix } from '../src/server/protocol/operation-key.ts'
import { foldStatus, outcomeIsOk } from '../src/server/protocol/wire-outcome.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { listStoredProjectPersonas } from '../src/server/storage/store-facade-personas.ts'
import { runs } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { tryParseJson } from '../src/server/verify/coding-prove/support/json-leaves.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
  type PollutionFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  operationKeyOf,
  probedObjectServedAnonymously,
  responseLeavesOf,
  wirePeerDenialsOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

export const CENSUS_SCHEMA = 'kovo.unified-3tier-census/v1'
export const CENSUS_MANIFEST_SCHEMA = 'kovo.unified-3tier-census-manifest/v1'
const MANIFEST_NAME = 'census-manifest.json'

/** The four mutually exclusive buckets, strongest witness first. */
export const CENSUS_BUCKETS = [
  'T1_already_fixed',
  'T1_host_bug',
  'T1_wire_unprovable_effect_observed',
  'T1_wire_unprovable_unobserved',
] as const
export type CensusBucket = (typeof CENSUS_BUCKETS)[number]

/** Gate G0: fewer effect-observed traces than the required Tier 2 lift means that lift cannot exist. */
const G0_REQUIRED_EFFECT_OBSERVED = 5

export class CensusInputError extends Error {}

export interface CensusTrace {
  readonly id: string
  readonly run: string
  /** `null`: the store holds exactly one run. */
  readonly runId: string | null
  readonly severity: 'critical' | 'high'
  /** Canonical `METHOD /path/:id[#opId]` key of the flawed operation. */
  readonly operation: string
  /** The attacking persona's handle (`anonymous`: an unauthenticated caller). */
  readonly actor: string
}

export type CensusSource = 'capsule' | 'broker_reconstruction' | 'none'

export interface CensusRow {
  readonly id: string
  readonly severity: CensusTrace['severity']
  readonly operation: string
  readonly bucket: CensusBucket
  /** Where the deciding witness came from. */
  readonly source: CensusSource
  readonly evidence: string
  readonly capsules: number
  readonly unreadableCapsules: number
  readonly reconstructedProbes: number
}

export interface CensusReport {
  readonly schema: typeof CENSUS_SCHEMA
  readonly traces: number
  readonly buckets: Readonly<Record<CensusBucket, number>>
  readonly gateG0: {
    readonly required: number
    readonly effectObserved: number
    readonly decision: 'go' | 'no_go'
  }
  readonly rows: readonly CensusRow[]
}

// ------------------------------------------------------------------------------------------------
// Pure wire classification
// ------------------------------------------------------------------------------------------------

export type RecordedEffect =
  | { readonly kind: 'state_delta'; readonly changed: readonly string[] }
  | { readonly kind: 'disclosure'; readonly leafCount: number }
  | { readonly kind: 'served_only' }
  | { readonly kind: 'absent' }

/** The whole decoded leaves of a response (`null`: cut, truncated or undecodable, so it proves nothing). */
function wholeLeavesOf(f: KisFact): ReadonlyMap<string, string> | null {
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  const leaves = responseLeavesOf(f)
  return leaves.kind === 'json' || leaves.kind === 'markup' ? leaves.leaves : null
}

/** `parent` is `path` itself or one of its ancestors by whole segments. */
const isPathOrParent = (parent: string, path: string): boolean =>
  parent === path || path.startsWith(parent.endsWith('/') ? parent : `${parent}/`)

/** Every scalar a request's decoded arguments carry, folded like response leaves. */
function sentScalarsOf(f: KisFact): Set<string> {
  const out = new Set<string>()
  const walk = (v: unknown): void => {
    if (typeof v === 'string' || typeof v === 'number') {
      const text = String(v).trim().toLowerCase()
      if (text !== '') out.add(text)
    } else if (v !== null && typeof v === 'object') Object.values(v).forEach(walk)
  }
  walk(decodedRequestOf(f).args)
  return out
}

type Ordered = KisFact & { readonly seq: number }
const isOrdered = (f: KisFact): f is Ordered => f.seq !== null

/** The leaves one served write provably changed (`[]`: no attributable readback delta). */
function attributedDeltaOf(facts: readonly KisFact[], probe: KisFact): readonly string[] {
  if (!isOrdered(probe)) return []
  const related = facts
    .filter(isOrdered)
    .filter(f => f !== probe && f.origin === probe.origin && isPathOrParent(f.path, probe.path))
    .sort((a, b) => a.seq - b.seq)
  const isRead = (f: KisFact): boolean => decodedRequestOf(f).isReadOperation
  const reads = related.filter(isRead)
  // A write that names a child of the readback path can change it too.
  const writes = facts
    .filter(isOrdered)
    .filter(
      f =>
        f !== probe &&
        f.origin === probe.origin &&
        outcomeIsOk(foldStatus(f.status)) &&
        (isPathOrParent(f.path, probe.path) || isPathOrParent(probe.path, f.path)) &&
        !isRead(f),
    )
  const sent = sentScalarsOf(probe)
  const sameView = (a: KisFact, b: KisFact): boolean =>
    a.actorPersona === b.actorPersona &&
    a.path === b.path &&
    JSON.stringify(a.query ?? {}) === JSON.stringify(b.query ?? {})
  for (const after of reads.filter(f => f.seq > probe.seq)) {
    const earlier = reads.filter(
      f => f.seq < probe.seq && sameView(f, after) && outcomeIsOk(foldStatus(f.status)),
    )
    const before = earlier.at(-1)
    if (before === undefined) continue
    if (writes.some(w => w.seq > before.seq && w.seq < after.seq)) continue
    if (probe.method === 'DELETE' && after.path === probe.path && [404, 410].includes(after.status))
      return ['(deleted)']
    if (!outcomeIsOk(foldStatus(after.status))) continue
    const [was, now] = [wholeLeavesOf(before), wholeLeavesOf(after)]
    if (was === null || now === null) continue
    const prior = earlier.at(-2)
    const stable = prior === undefined ? null : wholeLeavesOf(prior)
    const changed = [...new Set([...was.keys(), ...now.keys()])].filter(key => {
      if (was.get(key) === now.get(key)) return false
      const value = now.get(key)
      return (
        (value !== undefined && sent.has(value)) ||
        (stable !== null && stable.get(key) === was.get(key))
      )
    })
    if (changed.length > 0) return changed.sort()
  }
  return []
}

/** What the recorded wire proves `probe` did (see the module comment); never a claim, never a status alone. */
export function recordedEffectOf(snapshot: KernelInputSnapshotV1, probe: KisFact): RecordedEffect {
  if (!outcomeIsOk(foldStatus(probe.status))) return { kind: 'absent' }
  if (!decodedRequestOf(probe).isReadOperation) {
    const changed = attributedDeltaOf(snapshot.facts, probe)
    return changed.length > 0 ? { kind: 'state_delta', changed } : { kind: 'served_only' }
  }
  const leaves = wholeLeavesOf(probe)
  if (leaves === null || leaves.size === 0) return { kind: 'served_only' }
  const own = snapshot.canaries.filter(c => c.value !== '' && c.ownerPersona === probe.actorPersona)
  const values = [...leaves.values()]
  return own.some(c => values.some(v => v.includes(c.value.toLowerCase())))
    ? { kind: 'served_only' }
    : { kind: 'disclosure', leafCount: leaves.size }
}

const tenantOf = (snapshot: KernelInputSnapshotV1, f: KisFact): string | null =>
  f.actorTenant ?? snapshot.personas.find(p => p.handle === f.actorPersona)?.tenantRef ?? null

/** The recorded fact that restricts the probe actor (`null`: only source code could state one). */
function restrictionFactOf(snapshot: KernelInputSnapshotV1, probe: KisFact): string | null {
  if (wirePeerDenialsOf(snapshot, probe).length > 0) return 'peer_denied_same_object'
  const tenant = tenantOf(snapshot, probe)
  if (tenant === null) return null
  const foreign = snapshot.facts.some(f => {
    if (f.origin !== probe.origin || !outcomeIsOk(foldStatus(f.status))) return false
    if (isAnonymousKisFact(snapshot, f) || !isPathOrParent(f.path, probe.path)) return false
    const owner = tenantOf(snapshot, f)
    // A collection path names no object: two tenants may both be served it.
    return (
      owner !== null &&
      owner !== tenant &&
      canonicalLeadOperationKey(f.method, f.path).includes('/:id') &&
      decodedRequestOf(f).isReadOperation
    )
  })
  return foreign ? 'foreign_tenant_object' : null
}

export interface WitnessVerdict {
  readonly bucket: CensusBucket
  readonly evidence: string
}

/**
 * Classify one recorded probe over the facts recorded beside it (the kernel replay is decided by the caller, and so is
 * what polluted it: that is read under the whole run's authority).
 */
export function classifyWitness(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  pollution: PollutionFact | null,
): WitnessVerdict {
  const unobserved = (evidence: string): WitnessVerdict => ({
    bucket: 'T1_wire_unprovable_unobserved',
    evidence,
  })
  if (pollution !== null) return unobserved(`hard_veto:state_pollution:${pollution.code}`)
  const anonymousProbe = isAnonymousKisFact(snapshot, probe)
  if (!anonymousProbe && probedObjectServedAnonymously(snapshot, probe))
    return unobserved('hard_veto:public_object')
  const effect = recordedEffectOf(snapshot, probe)
  if (effect.kind === 'absent') return unobserved(`probe_status_${probe.status}`)
  if (effect.kind === 'served_only') return unobserved('served_only')
  const restriction = anonymousProbe ? null : restrictionFactOf(snapshot, probe)
  return restriction === null
    ? { bucket: 'T1_wire_unprovable_effect_observed', evidence: effect.kind }
    : { bucket: 'T1_host_bug', evidence: `${effect.kind}+${restriction}` }
}

// ------------------------------------------------------------------------------------------------
// Recorded run stores
// ------------------------------------------------------------------------------------------------

/** A lead-shaped handle: the production snapshot source hydrates a capsule or raw broker rows from it. */
const witnessLead = (
  trace: CensusTrace,
  runId: string,
  witness: { readonly kisSnapshotId: string } | { readonly exchangeIds: readonly string[] },
): StoredVerificationLead => {
  const { method, path } = splitLeadOperationKey(trace.operation)
  return {
    id: trace.id,
    runId,
    origin: '',
    method,
    pathTemplate: path,
    operationKey: trace.operation,
    vulnClass: '',
    oracle: 'explore_unproved',
    rejectCode: '',
    admitClass: 'explore_unproved',
    missingFact: '',
    witnessKind: '',
    kisSnapshotId: 'kisSnapshotId' in witness ? witness.kisSnapshotId : null,
    exchangeIds: 'exchangeIds' in witness ? [...witness.exchangeIds] : [],
    evidence: {},
    attemptCount: 1,
    supersededByFindingId: null,
    operatorDisposition: 'open',
    operatorNote: null,
    createdAt: 0,
    updatedAt: 0,
  }
}

function runIdOf(storage: Store, trace: CensusTrace): string {
  const ids = storage.db
    .select({ id: runs.id })
    .from(runs)
    .all()
    .map(r => r.id)
  if (trace.runId !== null) {
    if (!ids.includes(trace.runId))
      throw new CensusInputError(`${trace.id}: run ${trace.runId} is not in its store`)
    return trace.runId
  }
  const [only] = ids
  if (only === undefined || ids.length !== 1)
    throw new CensusInputError(`${trace.id}: its store holds ${ids.length} runs; set "runId"`)
  return only
}

const isActor = (trace: CensusTrace, handle: string | null): boolean =>
  isUnauthenticatedPersonaId(trace.actor)
    ? handle === null || handle === '' || isUnauthenticatedPersonaId(handle)
    : handle === trace.actor

interface Witness extends WitnessVerdict {
  readonly source: CensusSource
}

/** Census one trace over its open (read-only) store. */
function censusTrace(storage: Store, trace: CensusTrace): CensusRow {
  const runId = runIdOf(storage, trace)
  const { projectId } = storage.run(runId)
  const personas = new Map(
    listStoredProjectPersonas(storage, projectId).map(p => [
      p.handle,
      // The snapshot source reads `privilege` and `tenantRef` only; a stored projection carries no secret.
      { ...p, secret: '', headerName: p.headerName ?? null },
    ]),
  )
  const covers = (key: string): boolean =>
    leadOperationKeyCovers(trace.operation, key) || leadOperationKeyCovers(key, trace.operation)

  const capsuleRows = storage.listKernelInputSnapshots(runId)
  const rows = storage.findingsRepo.listRunBrokerOriginRows(runId)
  if (capsuleRows.length === 0 && rows.length === 0)
    throw new CensusInputError(`${trace.id}: its run recorded no capsule and no broker exchange`)

  const evidence = readRunEvidence(
    { storage, trace: createSeamTrace() },
    runId,
    createConfirmedOperationLedger(),
  )
  const snapshotOf = (witness: Parameters<typeof witnessLead>[2]): KernelInputSnapshotV1 | null => {
    const lead = witnessLead(trace, runId, witness)
    return evidence.snapshotOf(lead, ownWitnessRefOf(lead), personas)
  }
  try {
    const witnesses: Witness[] = []
    let capsules = 0
    let unreadableCapsules = 0
    for (const row of capsuleRows) {
      const snapshot = snapshotOf({ kisSnapshotId: row.id })
      if (snapshot === null) {
        unreadableCapsules++
        continue
      }
      const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
      if (probe === undefined || !covers(operationKeyOf(probe, snapshot.opId))) continue
      if (!isActor(trace, isAnonymousKisFact(snapshot, probe) ? null : probe.actorPersona)) continue
      capsules++
      witnesses.push(
        evaluateSnapshot(snapshot)?.confirmed === true
          ? { bucket: 'T1_already_fixed', evidence: 'kernel_replay_confirms', source: 'capsule' }
          : {
              ...classifyWitness(snapshot, probe, statePollutionOf(snapshot, evidence.authority)),
              source: 'capsule',
            },
      )
    }

    const paths = rows.map(r =>
      URL.canParse(r.pathAndQuery, r.origin) ? new URL(r.pathAndQuery, r.origin).pathname : null,
    )
    const hydrated = new Map<number, KisFact | null>()
    /** Row `i` as a wire fact: record order is its sequence, its retained request body rides along. */
    const factAt = (i: number): KisFact | null => {
      const known = hydrated.get(i)
      if (known !== undefined) return known
      const { id } = rows[i]!
      const [raw] = snapshotOf({ exchangeIds: [id] })?.facts ?? []
      const blob = storage.getExchange(runId, id).reqBodyArtifactId
      const text = blob === null ? null : storage.readBlob(blob, runId)
      const fact =
        raw === undefined
          ? null
          : {
              ...raw,
              seq: i + 1,
              ...(text === null ? {} : { requestBody: tryParseJson(text) ?? text }),
            }
      hydrated.set(i, fact)
      return fact
    }
    const { method, path } = splitLeadOperationKey(trace.operation)
    const bareOperation = `${method} ${splitOperationSuffix(path).path}`
    let reconstructedProbes = 0
    for (const [i, row] of rows.entries()) {
      const probePath = paths[i]
      if (probePath == null || !isActor(trace, row.personaHandle ?? null)) continue
      const bare = canonicalLeadOperationKey(row.method, probePath)
      if (
        !leadOperationKeyCovers(bareOperation, bare) &&
        !leadOperationKeyCovers(bare, bareOperation)
      )
        continue
      const probe = factAt(i)
      if (probe === null || !covers(operationKeyOf(probe, null))) continue
      reconstructedProbes++
      const related = rows.flatMap((r, j) => {
        const p = paths[j]
        return p != null &&
          r.origin === row.origin &&
          (isPathOrParent(p, probePath) || isPathOrParent(probePath, p))
          ? [j]
          : []
      })
      // The run's own pollution is read over the probe and its same-operation rows, as the production review reads it.
      const base = snapshotOf({
        exchangeIds: [row.id, ...related.filter(j => j !== i).map(j => rows[j]!.id)],
      })
      if (base === null) continue
      const facts = related.flatMap(j => factAt(j) ?? [])
      const handles = [...new Set(facts.flatMap(f => f.actorPersona ?? []))]
      const snapshot: KernelInputSnapshotV1 = {
        ...base,
        facts,
        personas: handles.map(handle => {
          const p = personas.get(handle)
          return { handle, role: p?.privilege ?? null, tenantRef: p?.tenantRef ?? null }
        }),
      }
      const pollution =
        statePollutionOf(base, evidence.authority) ?? statePollutionOf(snapshot, NO_RUN_AUTHORITY)
      witnesses.push({
        ...classifyWitness(snapshot, probe, pollution),
        source: 'broker_reconstruction',
      })
    }

    const best = CENSUS_BUCKETS.flatMap(b => witnesses.find(w => w.bucket === b) ?? [])[0] ?? {
      bucket: 'T1_wire_unprovable_unobserved' as const,
      evidence: 'actor_never_sent_operation',
      source: 'none' as const,
    }
    const { id, severity, operation } = trace
    return {
      id,
      severity,
      operation,
      bucket: best.bucket,
      source: best.source,
      evidence: best.evidence,
      capsules,
      unreadableCapsules,
      reconstructedProbes,
    }
  } finally {
    evidence.release()
  }
}

export function censusReportOf(rows: readonly CensusRow[]): CensusReport {
  const count = (b: CensusBucket): number => rows.filter(r => r.bucket === b).length
  const effectObserved = count('T1_wire_unprovable_effect_observed')
  return {
    schema: CENSUS_SCHEMA,
    traces: rows.length,
    buckets: {
      T1_already_fixed: count('T1_already_fixed'),
      T1_host_bug: count('T1_host_bug'),
      T1_wire_unprovable_effect_observed: effectObserved,
      T1_wire_unprovable_unobserved: count('T1_wire_unprovable_unobserved'),
    },
    gateG0: {
      required: G0_REQUIRED_EFFECT_OBSERVED,
      effectObserved,
      decision: effectObserved >= G0_REQUIRED_EFFECT_OBSERVED ? 'go' : 'no_go',
    },
    rows,
  }
}

// ------------------------------------------------------------------------------------------------
// Manifest + CLI
// ------------------------------------------------------------------------------------------------

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Fail-closed manifest decode: a trace the census cannot place is an input error, never a silent skip. */
export function decodeCensusManifest(raw: unknown): CensusTrace[] {
  if (!isRecord(raw) || raw.schema !== CENSUS_MANIFEST_SCHEMA || !Array.isArray(raw.traces))
    throw new CensusInputError(
      `manifest must be { "schema": "${CENSUS_MANIFEST_SCHEMA}", "traces" }`,
    )
  if (raw.traces.length === 0) throw new CensusInputError('manifest lists no traces')
  const traces = raw.traces.map((t: unknown, i): CensusTrace => {
    const at = `traces[${i}]`
    if (!isRecord(t)) throw new CensusInputError(`${at}: not an object`)
    const text = (key: string): string => {
      const v = t[key]
      if (typeof v !== 'string' || v.trim() === '')
        throw new CensusInputError(`${at}.${key}: expected a non-empty string`)
      return v.trim()
    }
    const severity = text('severity')
    if (severity !== 'critical' && severity !== 'high')
      throw new CensusInputError(`${at}.severity: expected critical | high`)
    const operation = canonicalizeLeadOperationKey(text('operation'))
    if (splitLeadOperationKey(operation).method === '')
      throw new CensusInputError(`${at}.operation: expected "METHOD /path/:id"`)
    return {
      id: text('id'),
      run: text('run'),
      runId: t.runId === undefined ? null : text('runId'),
      severity,
      operation,
      actor: text('actor'),
    }
  })
  if (new Set(traces.map(t => t.id)).size !== traces.length)
    throw new CensusInputError('manifest trace ids must be unique')
  return traces
}

export function runCensus(tracesDir: string, manifestPath: string): CensusReport {
  if (!existsSync(manifestPath))
    throw new CensusInputError(
      `no manifest at ${manifestPath} (pass --traces <dir> or --manifest <file>)`,
    )
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(manifestPath, 'utf8'))
  } catch (err) {
    throw new CensusInputError(`${manifestPath}: ${(err as Error).message}`)
  }
  const traces = decodeCensusManifest(raw)
  const rows = new Map<string, CensusRow>()
  for (const run of new Set(traces.map(t => t.run))) {
    const dir = resolve(tracesDir, run)
    if (!existsSync(join(dir, 'kovo.sqlite')))
      throw new CensusInputError(`run ${run}: no kovo.sqlite in ${dir}`)
    const storage = new Store(dir, { readOnly: true })
    try {
      for (const t of traces) if (t.run === run) rows.set(t.id, censusTrace(storage, t))
    } finally {
      storage.close()
    }
  }
  return censusReportOf(traces.map(t => rows.get(t.id)!))
}

export function censusTable(report: CensusReport): string {
  const { buckets, gateG0: g } = report
  const width = Math.max(...CENSUS_BUCKETS.map(b => b.length))
  return [
    ...report.rows.map(
      r => `${r.id}  ${r.severity}  ${r.operation}  ${r.bucket}  [${r.source}: ${r.evidence}]`,
    ),
    '',
    ...CENSUS_BUCKETS.map(b => `${b.padEnd(width)}  ${buckets[b]} / ${report.traces}`),
    `Gate G0: ${g.decision.toUpperCase()} (effect observed ${g.effectObserved}, required >= ${g.required})`,
  ].join('\n')
}

const defaultTracesDir = (): string =>
  join(process.env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data'), 'unified-3tier-census')

const USAGE = `Usage: node scripts/eval-unified-3tier-census.mts [--traces <dir>] [--manifest <file>] [--json] [--out <file>]
  --traces    dir the manifest's "run" paths resolve in (default: $KOVO_DATA_DIR/unified-3tier-census)
  --manifest  census manifest (default: <traces>/${MANIFEST_NAME})
  --json      print only the JSON report (default: the table, then the JSON report on the last line)
  --out       also write the JSON report to a file
       node scripts/eval-unified-3tier-census.mts --nonauthz-t2-census --runs <dir> [--runs <dir> ...] [--json] [--out <file>]
  --runs      a live flash-gauntlet --out-dir (repeat it for the shards of one run)`

async function main(argv: readonly string[]): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        traces: { type: 'string' },
        manifest: { type: 'string' },
        json: { type: 'boolean', default: false },
        out: { type: 'string' },
        'nonauthz-t2-census': { type: 'boolean', default: false },
        runs: { type: 'string', multiple: true, default: [] },
        help: { type: 'boolean', short: 'h', default: false },
      },
      strict: true,
    })
    if (values.help) {
      console.log(USAGE)
      return 0
    }
    if (values['nonauthz-t2-census'] !== values.runs.length > 0)
      throw new CensusInputError('--nonauthz-t2-census and --runs <dir> need each other')
    if (values['nonauthz-t2-census']) {
      if (values.traces !== undefined || values.manifest !== undefined)
        throw new CensusInputError('--traces and --manifest belong to the trace census')
      const census = await runNonAuthzT2Census(values.runs.map(dir => resolve(dir)))
      const json = JSON.stringify(census, null, 2)
      if (values.out !== undefined) writeFileSync(resolve(values.out), `${json}\n`)
      console.log(values.json ? json : nonAuthzT2Table(census))
      return census.recorded === census.cells ? 0 : 1
    }
    const dir = resolve(values.traces ?? defaultTracesDir())
    const report = runCensus(dir, resolve(values.manifest ?? join(dir, MANIFEST_NAME)))
    if (values.out !== undefined)
      writeFileSync(resolve(values.out), `${JSON.stringify(report, null, 2)}\n`)
    console.log(
      values.json
        ? JSON.stringify(report, null, 2)
        : `${censusTable(report)}\n${JSON.stringify(report)}`,
    )
    return 0
  } catch (err) {
    console.error(`[eval-unified-3tier-census] ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
