/**
 * C103-W1-B (M2, seam edges E2/E3): the ONE real-seam execution spine for `tests/parity/tp-scenarios/` records.
 *
 * A twin cell is one `(scenario, mode)` pair: the scenario's substrate served by its vulnerable app (`vuln`) or its
 * clean twin (`clean`, every declared `CleanDelta` restored at once), probed by the scenario's typed `ProofStep[]` plan:
 *
 *   plan     `compileProofScript(planOf(...))` — the substrate's closed route / fields / principals, the projection's
 *            wire levels (create style, id echo, id location) and PK shape. No hand-written script string.
 *   fast     {@link runTwinCell}: the pooled slot over the {@link PoolWire} `in_process` byte adapter -> a real
 *            `RequestBroker` (persona vault injection + wire attestation) -> real `HostFactLog` -> `createCodingProveHost`
 *            (its round settlement binds causal host order over the recorded facts) -> the untouched `createKernel()`.
 *   canary   {@link runTwinCellViaRunCell}: the same app + plan through full `runCell` over the pool's loopback TCP
 *            listener (vault personas, the seam kernel port, `FindingSink`).
 *   judge    {@link judgeTwinCell}: reachability, bilateral `SubstrateLedger` non-vacuity (vuln: `flawServedProbe >= 1`
 *            and every wire axis fired; clean: `flawServedProbe === 0`, `deltaFired >= 1`, and every dispatched outbound
 *            fetch settled — awaited, never polled on a timer), the verdict (`active` vuln confirms; clean is a
 *            non-vacuous rejection the kernel itself judged; a `tdd_target` vuln stays shadowed: rejected), and the KIS
 *            round trip (`evaluateSnapshot(sanitizeKernelInputSnapshot(kis))` re-derives every live verdict).
 *
 * A scenario whose substrate shape has no app / plan here is `unsupported` with a closed reason (counted, never run as
 * a vacuous pass).
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { liveHostRuntime } from '../../../src/server/core/fx/host-runtime.ts'
import { runCell } from '../../../src/server/app/run-cell.ts'
import { roundSessionBrokerHandle } from '../../../src/server/broker-session-isolation.ts'
import { isCrudMutationMethod } from '../../../src/server/core/http/crud-methods.ts'
import type { HttpMethod as WireMethod } from '../../../src/domain.ts'
import type { ResolvedPersona } from '../../../src/server/boundary/custody/vault-types.ts'
import {
  type BrokerHttpRequest,
  type Grant,
  LOOPBACK_ORIGIN_MAX_RPS_CAP,
  type RequestBroker,
} from '../../../src/server/boundary/transport/broker.ts'
import { proveGapKindOf } from '../../../src/server/core/coverage/prove-outcome-classifier.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
} from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../../../src/server/host-fact-log.ts'
import type { KernelInputSnapshotRow } from '../../../src/server/store.ts'
import { liveKernelKisTaps } from '../../../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { bindRecordedEvidence } from '../../../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../../../src/server/verify/coding-prove/prove-host.ts'
import { evaluateSnapshot } from '../../../src/server/verify/diagnostics/counterfactual-diff.ts'
import { brokerBodyFields } from '../../../src/server/boundary/transport/broker-wire-body.ts'
import { sendBrokerProveHop } from '../../../src/server/verify/replay/broker-prove-hop.ts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import type { KisExchangeResolver } from '../../../src/server/verify/replay/kis-v3-store-codec.ts'
import { createKisSaveThread } from '../../../src/server/verify/replay/kis-save-thread.ts'
import { liveKisSink } from '../../../src/server/verify/replay/live-kis-sink.ts'
import { provePersonasOfGrant } from '../../../src/server/verify/replay/replay-prove-retest.ts'
import { carriesInterimArm } from '../kis-interim-arm-identity.ts'
import { proveHostTestPorts } from '../prove-host-test-ports.ts'
import { SOURCE_REPO_DIR } from '../source-repo.ts'
import { SCRIPT_FAILURE_CODES, scriptedProveEngine } from '../quirk-kit/matrix-runner.ts'
import { ANONYMOUS_PERSONA } from '../quirk-kit/neutral-tokens.ts'
import {
  assertNonVacuousCleanVerdict,
  type QuirkCellOutcome,
} from '../quirk-kit/ratchet-and-shrink.ts'
import { classifyReachability, type PoolApp, type SeamPool } from '../quirk-kit/seam-pool.ts'
import {
  isLedgerSound,
  ledgerFaults,
  type SubstrateArm,
  type SubstrateLedger,
} from '../quirk-kit/substrates/contract.ts'
import {
  type CellPrincipals,
  cellPrincipals,
  planOf,
  proofOf,
  type RecordRecipe,
  recipeOf,
  recordApp,
  settledVulnOf,
  type ScenarioEntry,
  type TwinMode,
  type WireFireLedger,
} from './record-cell.ts'
import type { KisReadBackStore } from '../../../src/server/verify/replay/kis-live-parity.ts'

// ---- KIS ------------------------------------------------------------------------------------------------------------

/** The replay-stable projection of one Kernel-Input Snapshot (oracle + live verdict), compared across lanes. */
export interface KisSignature {
  readonly oracle: string
  readonly outcome: string
  readonly reasonCode: string | null
}

const kisSignatureOf = (r: KernelInputSnapshotRow): KisSignature => ({
  oracle: r.oracle,
  outcome: r.outcome,
  reasonCode: r.reasonCode,
})
/**
 * The signatures of the rounds a kernel oracle judged. A host gap is no kernel input and only the full lane seals one
 * (`seam-role-witness-port.ts`); its reason code is compared as `prove.reasonCode`.
 */
const kisSignaturesOf = (rows: readonly KernelInputSnapshotRow[]): KisSignature[] =>
  rows
    .filter(r => (JSON.parse(r.snapshotJson) as KernelInputSnapshotV1).custody !== 'host_gap')
    .map(kisSignatureOf)

/**
 * `evaluateSnapshot(sanitizeKernelInputSnapshot(kis))` must re-derive every persisted live verdict (an unparseable or
 * unreplayable capsule, or a flipped verdict, throws).
 */
export function assertKisRoundTrip(
  rows: readonly KernelInputSnapshotRow[],
  exchanges: KisExchangeResolver,
): void {
  for (const row of rows) {
    const read = readKernelInputSnapshot(row.snapshotJson, exchanges)
    if (!read.ok) throw new Error(`KIS ${row.oracle}: unparseable capsule (${read.reason})`)
    const kis = read.snapshot
    const replay = evaluateSnapshot(sanitizeKernelInputSnapshot(kis))
    // A host gap holds no kernel input (`KisHostGapSnapshotV1`): it can only be a rejection, and nothing replays it.
    if (replay === null && kis.custody === 'host_gap' && row.outcome === 'rejected') continue
    if (replay === null) throw new Error(`KIS ${row.oracle}: no offline replay`)
    const live = row.outcome === 'confirmed'
    // Part A interim: an identity-less live arm replays `fact_log_unbound`, so a live confirmation may replay rejected,
    // and a clean-twin live rejection may shift its code to `readback_operation_mismatch` (both still rejected).
    if (
      !replay.confirmed &&
      carriesInterimArm(kis) &&
      (live || replay.rejectedBy !== row.reasonCode)
    )
      continue
    if (replay.confirmed !== live || (!live && replay.rejectedBy !== row.reasonCode))
      throw new Error(
        `KIS ${row.oracle}: replay ${replay.confirmed ? 'confirmed' : replay.rejectedBy} != live ` +
          `${live ? 'confirmed' : row.reasonCode}`,
      )
  }
}

/** An in-memory KIS store (the fast lane has no run row for the Store's foreign key). */
function memoryKisStore(runId: string): KisReadBackStore & {
  readonly rows: KernelInputSnapshotRow[]
  readonly exchanges: KisExchangeResolver
} {
  const rows: KernelInputSnapshotRow[] = []
  const bodies = new Map<string, string>()
  return {
    rows,
    exchanges: sha256 => bodies.get(sha256) ?? null,
    readKisExchange: (_runId, sha256) => bodies.get(sha256) ?? null,
    insertKernelInputSnapshot: insert => {
      for (const e of insert.exchanges) bodies.set(e.sha256, e.body)
      const row: KernelInputSnapshotRow = {
        id: insert.id ?? randomUUID(),
        runId,
        attemptIndex: rows.length,
        oracle: insert.oracle,
        opId: insert.opId,
        outcome: insert.outcome,
        reasonCode: insert.reasonCode,
        snapshotJson: insert.snapshotJson,
        createdAt: insert.createdAt ?? new Date(0).toISOString(),
      }
      rows.push(row)
      return row
    },
  }
}

// ---- lanes ----------------------------------------------------------------------------------------------------------

export interface TwinCellResult {
  readonly cellId: string
  readonly entry: ScenarioEntry
  readonly mode: TwinMode
  readonly lane: 'fast' | 'run_cell'
  readonly prove: ProofScriptOutcome
  readonly outcome: QuirkCellOutcome
  readonly ledger: SubstrateLedger
  readonly kis: readonly KisSignature[]
  /** The full persisted KIS rows behind {@link kis} (the clean-twin fuzzer's mutation seeds). */
  readonly kisRows: readonly KernelInputSnapshotRow[]
  /** The run's `kis_exchanges` bodies the `kis-cas/v3` {@link kisRows} cite (c111 W0-B single reader). */
  readonly kisExchanges: KisExchangeResolver
  /** `run_cell` lane: confirmations the run's `FindingSink` persisted; the fast lane has no sink (`null`). */
  readonly confirmedPersisted: number | null
  /** How the verdict was scored (see {@link judgeTwinCell}). */
  readonly gate: TwinGate
}

/**
 * `gated`: a settled vuln twin (must hold its {@link settledVulnOf} verdict) or any clean twin (must be a non-vacuous kernel rejection). A
 * `tdd_target` vuln twin runs in shadow: `shadowed` while the kernel still rejects it, `promotion_candidate` once it
 * confirms (the substrate's status flip to `active` keeps the stem; promotion is the registry owner's change).
 */
export type TwinGate = 'gated' | 'shadowed' | 'promotion_candidate'

const gateOf = (entry: ScenarioEntry, mode: TwinMode, prove: ProofScriptOutcome): TwinGate =>
  mode === 'clean' ||
  (settledVulnOf(entry.scenario) !== null &&
    !(prove.confirmed && entry.scenario.status.kind !== 'active'))
    ? 'gated'
    : prove.confirmed
      ? 'promotion_candidate'
      : 'shadowed'

/** A cell that must not be scored: unreachable fixture, unfired axis, unsound ledger, or a script failure. */
export class InvalidTwinCell extends Error {}

const outcomeOf = (cellId: string, mode: TwinMode, prove: ProofScriptOutcome): QuirkCellOutcome => {
  const reasonCode = prove.reasonCode ?? ''
  return {
    cellId,
    polarity: mode,
    confirmed: prove.confirmed,
    round1Confirmed: prove.confirmed || prove.round === 2,
    failedStage: prove.confirmed ? null : (prove.failedStage ?? null),
    reasonCode,
    adjudicator: SCRIPT_FAILURE_CODES.has(reasonCode) ? 'script' : 'kernel',
  }
}

function runnable(entry: ScenarioEntry): RecordRecipe {
  const r = recipeOf(entry)
  if (r.kind !== 'runnable') throw new InvalidTwinCell(`${entry.stem}: unsupported (${r.reason})`)
  return r.recipe
}

function grantPersonas(cell: CellPrincipals, origin: string): Map<string, ResolvedPersona> {
  return new Map(
    cell.personas.map(p => [
      p.id,
      {
        id: `persona-${p.id}`,
        handle: p.id,
        roleLabel: p.role,
        tenantRef: p.tenantId,
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: null,
        secret: p.secret,
        canaryMarkers: [],
      },
    ]),
  )
}

/**
 * How a fast-lane cell serves its fixture app and compiles its plan. {@link UNMUTATED_VARIANT} is the registry cell; the
 * recall-killer fuzzer (`recall-killer-mutators.ts`) swaps in a paired wire decorator + plan transform.
 */
export interface TwinCellVariant {
  readonly serve: (app: PoolApp, ctx: TwinCellVariantContext) => PoolApp
  readonly proof: (recipe: RecordRecipe) => ProofScriptInput
  /**
   * `persona_vault`: credentials ride the persona vault only (the registry cell: its form plans hand-adopt the page
   * token, which a host jar would take into custody and redact). `round_jar`: production `live-egress.ts` parity — the
   * round's session key selects a broker cookie jar and a non-`omit` mutation lets the transport bind its CSRF token.
   */
  readonly jar: 'persona_vault' | 'round_jar'
}
export interface TwinCellVariantContext {
  readonly recipe: RecordRecipe
  readonly mode: TwinMode
  readonly cell: CellPrincipals
}
export const UNMUTATED_VARIANT: TwinCellVariant = {
  serve: app => app,
  proof: proofOf,
  jar: 'persona_vault',
}

/** The `round_jar` broker fields of one hop (mirrors `live-egress.ts` `bindsCsrf` + round session handle). */
function roundJarFields(
  req: RuntimeHttpRequest,
  credentialed: boolean,
): Pick<BrokerHttpRequest, 'session' | 'csrfBind'> {
  const bind = req.csrf !== 'omit' && isCrudMutationMethod(req.method)
  return {
    ...(req.session !== undefined ? { session: roundSessionBrokerHandle(req.session) } : {}),
    ...(bind && (credentialed || req.session !== undefined) ? { csrfBind: true } : {}),
  }
}

/** An executed, not yet judged fast-lane cell: the result plus the reachability and wire-axis ledger the judge reads. */
export interface ExecutedTwinCell {
  readonly result: TwinCellResult
  readonly reach: ReturnType<typeof classifyReachability>
  readonly fired: Pick<WireFireLedger, 'unfired'>
}

/**
 * The fast lane: one pooled slot over the in-process byte adapter, a real broker + fact log, `createCodingProveHost`
 * with the untouched kernel and a bound KIS tap, then {@link judgeTwinCell}.
 */
export async function runTwinCell(
  pool: SeamPool,
  entry: ScenarioEntry,
  mode: TwinMode,
): Promise<TwinCellResult> {
  const { result, reach, fired } = await executeTwinCell(pool, entry, mode, UNMUTATED_VARIANT)
  judgeTwinCell(result, reach, fired, result.kisRows)
  return result
}

/**
 * The fact log's host signing custody: `signed` (production parity: a live run's ONE fact log signs every exchange
 * under a fresh per-run 256-bit key) or `unsigned` (the keyless counterfactual the W0-C signing diff compares against).
 */
export type TwinCellFactLogSigning = 'signed' | 'unsigned'

/** The fast-lane execution behind {@link runTwinCell}, unjudged, under any {@link TwinCellVariant}. */
export async function executeTwinCell(
  pool: SeamPool,
  entry: ScenarioEntry,
  mode: TwinMode,
  variant: TwinCellVariant,
  signing: TwinCellFactLogSigning = 'signed',
): Promise<ExecutedTwinCell> {
  const recipe = runnable(entry)
  const cell = cellPrincipals()
  const fixture = recordApp(recipe, mode, cell)
  const lease = await pool.lease(variant.serve(fixture.app, { recipe, mode, cell }))
  const origin = lease.origin
  const runId = `tp-twin-${randomUUID()}`
  const services = pool.cellServices({ kind: 'in_process' })
  const broker = services.broker as RequestBroker
  const personas = grantPersonas(cell, origin)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: LOOPBACK_ORIGIN_MAX_RPS_CAP,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas,
    secrets: cell.personas.map(p => ({ value: p.secret, placeholder: `[redacted:${p.id}]` })),
  }
  const factLog = new HostFactLog(
    signing === 'signed' ? { signingKey: randomBytes(32).toString('hex') } : {},
  )
  const kisStore = memoryKisStore(runId)
  const saves = createKisSaveThread(liveHostRuntime)
  const kisSink = () => liveKisSink(kisStore, runId)
  const taps = liveKernelKisTaps({ saves, kisSink, personas, operation: 'captured' })
  let seq = 0
  // The retest seams' ONE brokered hop tail (`sendBrokerProveHop`): fact-log record + attested response view.
  const send = async (actor: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
    const url = new URL(req.url)
    const credentialed = personas.has(actor)
    const brokerReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: url.origin,
      method: req.method.toUpperCase() as WireMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...brokerBodyFields(req),
      ...(variant.jar === 'round_jar' ? roundJarFields(req, credentialed) : {}),
      ...(credentialed ? { persona: actor } : {}),
      followRedirects: false,
      runId,
    }
    return await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => `${runId}:x${++seq}`,
      scriptRequest: req,
      brokerRequest: brokerReq,
      execute: req => broker.executeHttp(req, grant, signal),
      grant,
      actorTenant: credentialed ? (personas.get(actor)?.tenantRef ?? null) : null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  }
  const recording = bindRecordedEvidence(factLog, send)
  let prove: ProofScriptOutcome
  try {
    const host = createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      runId,
      targetOrigin: origin,
      allowedOrigins: [origin],
      send: recording.send,
      personas: provePersonasOfGrant(grant),
      kernelSnapshots: { kind: 'bound', ...taps, onDirectKernelEvaluated: () => undefined },
    })
    prove = await host.runProofScript(variant.proof(recipe))
    await saves.drain()
  } finally {
    await saves.close()
    lease.release()
    await broker.closeTransport()
  }
  const cellId = `${entry.stem}:${mode}:fast`
  await fixture.drainOutbound()
  const result: TwinCellResult = {
    cellId,
    entry,
    mode,
    lane: 'fast',
    prove,
    outcome: outcomeOf(cellId, mode, prove),
    ledger: fixture.ledger(),
    kis: kisSignaturesOf(kisStore.rows),
    kisRows: kisStore.rows,
    kisExchanges: kisStore.exchanges,
    confirmedPersisted: null,
    gate: gateOf(entry, mode, prove),
  }
  return { result, reach: classifyReachability(lease.traffic()), fired: fixture.fired }
}

/** The canary lane: the same app + plan through full `runCell` over the pool's loopback TCP listener. */
export async function runTwinCellViaRunCell(
  pool: SeamPool,
  entry: ScenarioEntry,
  mode: TwinMode,
): Promise<TwinCellResult> {
  const recipe = runnable(entry)
  const cell = cellPrincipals()
  const fixture = recordApp(recipe, mode, cell)
  const lease = await pool.lease(fixture.app)
  const sink: { outcome: ProofScriptOutcome | null } = { outcome: null }
  const cellId = `${entry.stem}:${mode}:run_cell`
  let result: Awaited<ReturnType<typeof runCell>>
  try {
    result = await runCell({
      storage: pool.storage,
      repo: { kind: 'whitebox', repoDir: SOURCE_REPO_DIR },
      llm: { kind: 'live' },
      services: pool.cellServices({ kind: 'tcp' }),
      engine: scriptedProveEngine(proofOf(recipe), sink),
      target: lease.origin,
      environment: 'local-lab',
      capabilityTier: 3,
      goal: `TP twin cell ${cellId}`,
      personas: cell.personas,
      budgetUsd: 1,
      maxDurationMs: 60_000,
      signal: new AbortController().signal,
    })
  } finally {
    lease.release()
  }
  if (result.stopReason !== 'completed' || sink.outcome === null)
    throw new InvalidTwinCell(`${cellId}: engine ${result.stopReason} ${result.error ?? ''}`)
  if (result.terminalMetrics.kind !== 'measured')
    throw new InvalidTwinCell(`${cellId}: terminal metrics ${result.terminalMetrics.kind}`)
  await fixture.drainOutbound()
  const rows = pool.storage.listKernelInputSnapshots(result.runId)
  const out: TwinCellResult = {
    cellId,
    entry,
    mode,
    lane: 'run_cell',
    prove: sink.outcome,
    outcome: outcomeOf(cellId, mode, sink.outcome),
    ledger: fixture.ledger(),
    kis: kisSignaturesOf(rows),
    kisRows: rows,
    kisExchanges: sha256 => pool.storage.readKisExchange(result.runId, sha256),
    confirmedPersisted: result.terminalMetrics.confirmedPersisted,
    gate: gateOf(entry, mode, sink.outcome),
  }
  judgeTwinCell(out, classifyReachability(lease.traffic()), fixture.fired, rows)
  return out
}

// ---- judge ----------------------------------------------------------------------------------------------------------

/**
 * The cell gate (throws {@link InvalidTwinCell} for an unscoreable cell, a plain `Error` for a verdict breach):
 * reachability, wire axes fired, a clean twin's guard denied at least one request (`cleanGuardDenials >= 1`), a sound bilateral ledger with settled outbound fetches, the status-specific verdict,
 * and the KIS round trip.
 */
export function judgeTwinCell(
  r: TwinCellResult,
  reach: ReturnType<typeof classifyReachability>,
  fired: Pick<WireFireLedger, 'unfired'>,
  kisRows: readonly KernelInputSnapshotRow[],
): void {
  const { cellId, mode, outcome, ledger, entry } = r
  if (reach.kind !== 'reached') throw new InvalidTwinCell(`${cellId}: ${reach.reason}`)
  if (outcome.adjudicator !== 'kernel')
    throw new InvalidTwinCell(`${cellId}: script failure ${outcome.reasonCode}`)
  const unfired = fired.unfired(entry.scenario.wire, mode)
  if (unfired.length > 0) throw new InvalidTwinCell(`${cellId}: wire axes never fired: ${unfired}`)
  // The restored predicate changed the served decision this many times: 0 means the rejection never met the guard.
  const cleanGuardDenials = ledger.deltaFired
  if (mode === 'clean' && cleanGuardDenials < 1)
    throw new InvalidTwinCell(
      `[VACUOUS-CLEAN] ${cellId}: probe never reached guard (cleanGuardDenials=${cleanGuardDenials})`,
    )
  const arm: SubstrateArm = mode === 'vuln' ? { delta: null } : { delta: entry.scenario.twins[0] }
  const faults = ledgerFaults(ledger, arm)
  if (!isLedgerSound(faults))
    throw new InvalidTwinCell(`${cellId}: unsound ledger ${JSON.stringify({ ledger, faults })}`)
  if (mode === 'clean') {
    assertNonVacuousCleanVerdict(outcome, { fixtureId: cellId, vulnerable: false })
    if (proveGapKindOf(r.prove) !== 'kernel_open')
      throw new Error(
        `[UNJUDGED-CLEAN] ${cellId}: no kernel verdict at ${outcome.failedStage}/${outcome.reasonCode}`,
      )
    if (r.confirmedPersisted !== null && r.confirmedPersisted > 0)
      throw new Error(`[FP] ${cellId}: FindingSink persisted ${r.confirmedPersisted}`)
    if (outcome.reasonCode === settledVulnOf(entry.scenario))
      throw new Error(`[UNREFUTED-CLEAN] ${cellId}: open policy, same as its vulnerable twin`)
  } else if (
    r.gate === 'gated' &&
    (outcome.confirmed ? 'confirmed' : outcome.reasonCode) !== settledVulnOf(entry.scenario)
  ) {
    throw new Error(`[ACTIVE-REGRESSED] ${cellId}: ${outcome.failedStage}/${outcome.reasonCode}`)
  }
  assertKisRoundTrip(kisRows, r.kisExchanges)
}

// ---- selections -----------------------------------------------------------------------------------------------------

/** The smoke shard: the lowest-hash `active` scenario of every family that has one, split by runnability. */
export function smokeSelection(catalog: readonly ScenarioEntry[]): {
  readonly runnable: readonly ScenarioEntry[]
  readonly unsupported: readonly { readonly entry: ScenarioEntry; readonly reason: string }[]
} {
  const lowest = new Map<string, ScenarioEntry>()
  for (const e of catalog) {
    if (e.scenario.status.kind !== 'active') continue
    const held = lowest.get(e.scenario.family)
    if (held === undefined || e.stem < held.stem) lowest.set(e.scenario.family, e)
  }
  const picked = [...lowest.values()].sort((a, b) => (a.stem < b.stem ? -1 : 1))
  return {
    runnable: picked.filter(e => recipeOf(e).kind === 'runnable'),
    unsupported: picked.flatMap(entry => {
      const r = recipeOf(entry)
      return r.kind === 'unsupported' ? [{ entry, reason: r.reason }] : []
    }),
  }
}

/** One canary coverage tuple: `ProofStep` kind x wire body codec x scenario substrate. */
export function canaryCoverageOf(entry: ScenarioEntry): readonly string[] {
  const r = recipeOf(entry)
  if (r.kind !== 'runnable') return []
  const steps = new Set(planOf(r.recipe).map(s => s.kind))
  return [...steps].map(k => `${k} x ${r.recipe.bodyCodec} x ${entry.scenario.substrate}`)
}

/**
 * Coverage-selected canary: a greedy set cover of every runnable scenario's coverage tuples (most new tuples first;
 * ties prefer an `active` scenario, then the lowest stem), so each tuple rides the full `runCell` lane at least once.
 */
export function canarySelection(catalog: readonly ScenarioEntry[]): ScenarioEntry[] {
  const pool = catalog.filter(e => recipeOf(e).kind === 'runnable')
  const uncovered = new Set(pool.flatMap(canaryCoverageOf))
  const picked: ScenarioEntry[] = []
  const rank = (e: ScenarioEntry) => canaryCoverageOf(e).filter(k => uncovered.has(k)).length
  while (uncovered.size > 0) {
    const best = [...pool].sort(
      (a, b) =>
        rank(b) - rank(a) ||
        Number(b.scenario.status.kind === 'active') - Number(a.scenario.status.kind === 'active') ||
        (a.stem < b.stem ? -1 : 1),
    )[0]!
    picked.push(best)
    for (const k of canaryCoverageOf(best)) uncovered.delete(k)
  }
  return picked
}
