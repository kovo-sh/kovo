#!/usr/bin/env node
/**
 * Oracle Upper-Bound Verifier Runner (`$0` LLM, defensive QA verifier-ceiling measurement).
 *
 * Serves each case's deterministic turn script (`upper-bound-cases.ts` loopback twin, or an external ground-truth
 * case) via `SynthLlmServer` to the REAL `Execution` and untouched confirmation kernel (verdicts come only from the
 * kernel).
 *
 *   npx tsx scripts/oracle-upper-bound.ts --mode loopback [--case <id>] [--out <json>]
 *   npx tsx scripts/oracle-upper-bound.ts --external-case <gt-case.json> [--external-case ...] [--concurrency <n>]
 *     [--verifier stub|docker] [--target-url <origin>] [--personas <personas.json>]
 *     (`stub` skips sandbox trace modes B/D and `browser_exec` routes; `docker` = worker image + real Chromium)
 *     [--guard-anchor <relPath:line> [--guard-scope target|sibling]]
 *     [--farm-dir ~/warm-farm] [--no-whitebox]  (farm OOB relay from `<farmDir>/state/<app>/farm.json`, else the
 *     personas file's state dir; white-box: the case's `repoDir`, else `<farmDir>/repos/<app>[-clean]`)
 *     (live farm targets run ONLY from external `kovo.proof-gt-case/v1` cases: `upper-bound-external-case.ts`;
 *     a case's declared `quarantine` code yields a `quarantined` row: benchmark-cohort-integrity.mts)
 *   node scripts/oracle-upper-bound.ts --external-cases <manifest.json> | --external-cases-stdin
 *     (JSON array or NDJSON stream of requests, with one scorecard response per request; see upper-bound-batch.ts)
 *   [--force-browser-floor]  (keep the browser landing crawl even on HTTP-only external cases)
 *   [--dump-snapshot <path>]  (single case only: write the run's sealed `KernelInputSnapshotV1` JSON, else `null`)
 *
 * Exit codes: 0 >= 1 case ran and every ran case matched `expectedConfirmed`; 1 mismatch / clean-twin FP / error /
 * zero ran cases (all skipped: unreachable farm, missing state); 2 usage error.
 */
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createUpperBoundCli, UsageError } from './lib/upper-bound-cli.ts'
import {
  kovoRunChain,
  resolveProveGuardAnchor,
  type ProveGuardAnchorOptions,
} from './lib/kovo-run-prove-script.ts'
import {
  collectUpperBoundDiagnostics,
  extractDbOwnershipCounters,
  readRunEngineCounters,
  scrubDiagnosticText,
  topRejectedAttempts,
  UPPER_BOUND_DETAIL_MAX_CHARS,
  type UpperBoundCaseDiagnostics,
} from './lib/upper-bound-diagnostics.ts'
import { extractRunKernelSnapshot, writeSnapshotDump } from './lib/upper-bound-snapshot-dump.ts'
import * as oobRelay from './lib/upper-bound-oob-relay.ts'
import {
  collectReceiptAttribution,
  designatedProveOracles,
  resolveExternalOobRelay,
  resolveExternalRepoDir,
  scoreUpperBoundRun,
  type ExternalUpperBoundCase,
  type UpperBoundAttemptAttribution,
  type UpperBoundUnscoredReason,
} from './lib/upper-bound-external-case.ts'
import {
  parseFarmPersonas,
  personaSecrets,
  projectPersonaCredential,
  resolveRoles,
  type UpperBoundPersona,
} from './lib/upper-bound-personas.ts'
import { resolveCanaryHost } from '../src/server/core/config/canary-host.ts'
import {
  type LabFsSentinelMap,
  resolveLabFsSentinelForOrigins,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import type {
  runSynthExecution,
  SynthPersonaSnapshot,
  SynthTargetPersona,
  SynthVerifierKind,
} from './lib/synth-llm/execution-harness.ts'
import { idealOraclePolicy } from './lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from './lib/synth-llm/server.ts'
import { startLoopbackNotesTwin } from './lib/upper-bound-loopback-twin.ts'
import { verifierCapabilitySkip } from './lib/upper-bound-runtime-capabilities.ts'
import { withSessionStaticMemo } from '../src/server/orchestration/session-static-memo.ts'
import { quarantineTally, type QuarantineDisposition } from './lib/benchmark-cohort-integrity.mts'
import {
  SANDBOX_TRACE_MODES,
  selectLoopbackCases,
  type UpperBoundCaseSpec,
  type UpperBoundRoles,
  type UpperBoundRuntime,
} from './lib/upper-bound-cases.ts'

export { parseFarmPersonas, projectPersonaCredential, resolveRoles, type UpperBoundPersona }
export { scoreUpperBoundRun, startLoopbackNotesTwin }

/** Farm reachability probe wall-clock (one GET of the target origin before a case runs). */
const REACHABILITY_PROBE_TIMEOUT_MS = 3_000
/** Per-case run wall-clock defaults (`--timeout-ms` overrides): hermetic loopback twin vs warm-farm app. */
const LOOPBACK_CASE_TIMEOUT_MS = 20_000
const FARM_CASE_TIMEOUT_MS = 180_000

export const UPPER_BOUND_SCORECARD_FORMAT = 'kovo-upper-bound-scorecard-v1'

export interface ResolvedUpperBoundTarget {
  readonly origin: string
  readonly personas: readonly UpperBoundPersona[]
  readonly seed: Readonly<Record<string, unknown>>
  /** White-box source tree (`<farmDir>/repos/<app>[-clean]`) attached to the run as `bench/<app>`. */
  readonly repoDir?: string
  /** Farm container-to-container OOB relay (`personaSeed.ssrf_canary.oob_relay`), leased per case. */
  readonly oobRelay?: oobRelay.FarmOobRelay
  stop(): Promise<void>
}

export interface UpperBoundCaseResult {
  readonly id: string
  readonly app: string
  readonly variant: UpperBoundCaseSpec['variant']
  readonly oracleFamily: string
  readonly protocol: UpperBoundCaseSpec['protocol']
  readonly mode: UpperBoundCaseSpec['mode']
  readonly expectedConfirmed: boolean
  readonly confirmed: boolean
  readonly passed: boolean
  readonly outcome: 'ran' | 'skipped' | 'quarantined'
  /** Fail-closed quarantine disposition (`outcome: 'quarantined'` only): never run, never an unmodeled miss. */
  readonly quarantine: QuarantineDisposition | null
  readonly skipReason: string | null
  readonly rejectedBy: string | null
  readonly failedStage: string | null
  readonly runStatus: string | null
  readonly verifyConfirmations: number
  readonly verifyRejections: number
  /** Designated `kovo_prove` verdict oracle (`collectReceiptAttribution`); `null` when unscored / skip. */
  readonly oracle: string | null
  /** Kernel rule of the designated confirmation's own receipt; `null` when not confirmed / unscored / skip. */
  readonly familyOrRule: string | null
  /** Ran case whose designated verdict is not attributable 1-to-1 (scored failed; never dropped from the denominator). */
  readonly unscoredReason: UpperBoundUnscoredReason | null
  /** Run-wide rejection histogram (floor probes included); forensics only, never the headline `rejectedBy`. */
  readonly topRejectedAttempts: ReadonlyArray<{
    failedStage: string
    reasonCode: string
    count: number
  }>
  /** Persona rows as persisted in the run's `Store` (handle / authKind / tenantRef / privilege; secret-free). */
  readonly personas: readonly SynthPersonaSnapshot[]
  /** True when the case ran white-box (the farm repo was attached to the run's project repo dir). */
  readonly whiteboxAttached: boolean
  readonly durationMs: number
  /** Failing ran cases only: secret-free digest of the last `verify_result` event (`<= 200` chars). */
  readonly detail?: UpperBoundCaseDiagnostics['detail']
  /** Failing ran cases only: last `16` exchanges as `{ persona, method, path, status }` (no headers / bodies). */
  readonly exchangeStatuses?: UpperBoundCaseDiagnostics['exchangeStatuses']
  /** Failing ran cases only: the run's `persona.auth_failed` events (a failed persona login paused the run). */
  readonly personaAuthFailed?: UpperBoundCaseDiagnostics['personaAuthFailed']
  /** Non-zero DB ownership-plane counters of the run (`coding_prove.db_row_*`, …); omitted when none fired. */
  readonly dbOwnershipCounters?: Readonly<Record<string, number>>
}

export interface UpperBoundScorecard {
  readonly format: typeof UPPER_BOUND_SCORECARD_FORMAT
  readonly targetMode: 'loopback' | 'farm'
  readonly cases: readonly UpperBoundCaseResult[]
  readonly aggregate: {
    readonly verifierCeilingPct: number
    readonly cleanTwinFp: number
    readonly totalCases: number
    readonly passed: number
    readonly failed: number
    readonly skipped: number
    readonly quarantined: Readonly<Record<QuarantineDisposition, number>>
  }
}

// ---------------------------------------------------------------------------------------------
// External-case target resolution (`state/<app>[-clean]/{farm.json,personas.json}` overrides)
// ---------------------------------------------------------------------------------------------

export interface FarmTargetOptions {
  readonly farmDir?: string
  readonly targetUrl?: string
  readonly personasFile?: string
  /** Disable auto-attaching `<farmDir>/repos/<app>` (default: attach whenever it exists). */
  readonly noWhitebox?: boolean
}

const readJson = (path: string): unknown => JSON.parse(readFileSync(path, 'utf8')) as unknown

async function reachable(origin: string): Promise<boolean> {
  try {
    await fetch(origin, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(REACHABILITY_PROBE_TIMEOUT_MS),
    })
    return true
  } catch {
    return false
  }
}

/**
 * The farm's white-box source tree for `spec`: `<farmDir>/repos/<app>-clean` for clean twins (falling back to
 * `<farmDir>/repos/<app>`), `<farmDir>/repos/<app>` otherwise; `null` when absent or `noWhitebox` is set.
 */
export function resolveFarmRepoDir(
  spec: Pick<UpperBoundCaseSpec, 'app' | 'variant'>,
  opts: Pick<FarmTargetOptions, 'farmDir' | 'noWhitebox'>,
): string | null {
  if (!opts.farmDir || opts.noWhitebox === true) return null
  const names = spec.variant === 'clean' ? [`${spec.app}-clean`, spec.app] : [spec.app]
  for (const name of names) {
    const dir = join(opts.farmDir, 'repos', name)
    if (oobRelay.isDir(dir)) return resolve(dir)
  }
  return null
}

/**
 * Resolve an external `kovo.proof-gt-case/v1` variant (origin, personas, per-case OOB relay, and the farm's white-box
 * `repos/<app>[-clean]` tree), or a structured skip.
 */
export async function resolveExternalTarget(
  ext: ExternalUpperBoundCase,
  farmDir: string | undefined,
  noWhitebox = false,
): Promise<ResolvedUpperBoundTarget | { skip: string }> {
  if (!existsSync(ext.personasFile)) return { skip: 'personas_file_missing' }
  const oob = resolveExternalOobRelay(ext, farmDir)
  if ('skip' in oob) return oob
  const repo = resolveExternalRepoDir(ext, farmDir, noWhitebox, farmRoot =>
    resolveFarmRepoDir(ext.spec, { farmDir: farmRoot, noWhitebox }),
  )
  if ('skip' in repo) return repo
  if (!(await reachable(ext.origin))) return { skip: 'target_unreachable' }
  const personas = parseFarmPersonas(readJson(ext.personasFile))
  const { repoDir } = repo
  return {
    origin: ext.origin,
    personas,
    seed: {},
    ...(repoDir ? { repoDir } : {}),
    ...(oob.relay ? { oobRelay: oob.relay } : {}),
    stop: async () => undefined,
  }
}

// ---------------------------------------------------------------------------------------------
// Case execution through the REAL Execution + confirmation kernel
// ---------------------------------------------------------------------------------------------

const baseResult = (spec: UpperBoundCaseSpec) => ({
  id: spec.id,
  app: spec.app,
  variant: spec.variant,
  oracleFamily: spec.oracleFamily,
  protocol: spec.protocol,
  mode: spec.mode,
  expectedConfirmed: spec.expectedConfirmed,
})

const skipped = (spec: UpperBoundCaseSpec, reason: string): UpperBoundCaseResult => ({
  ...baseResult(spec),
  confirmed: false,
  passed: false,
  outcome: 'skipped',
  skipReason: reason,
  quarantine: null,
  rejectedBy: null,
  failedStage: null,
  runStatus: null,
  verifyConfirmations: 0,
  verifyRejections: 0,
  oracle: null,
  familyOrRule: null,
  unscoredReason: null,
  topRejectedAttempts: [],
  personas: [],
  whiteboxAttached: false,
  durationMs: 0,
})

/** A case that threw before scoring: a ran, failed row (`runStatus: 'error'`) with a scrubbed, capped detail. */
const erroredCase = (
  spec: UpperBoundCaseSpec,
  err: unknown,
  secrets: readonly string[],
  durationMs: number,
): UpperBoundCaseResult => {
  const e = err instanceof Error ? err : new Error(String(err))
  const text = scrubDiagnosticText(`error=${e.name}: ${e.message}`, secrets)
  return {
    ...skipped(spec, ''),
    outcome: 'ran',
    skipReason: null,
    runStatus: 'error',
    durationMs,
    detail: text.slice(0, UPPER_BOUND_DETAIL_MAX_CHARS),
    exchangeStatuses: [],
  }
}

/** Guard fields are validated once per run (`resolveProveGuardAnchor`) and rendered into every case's chain. */
interface CaseRunContext extends ProveGuardAnchorOptions {
  readonly server: SynthLlmServer
  readonly timeoutMs: number
  readonly verifier: SynthVerifierKind
  /** The Execution entry, loaded once by `runUpperBound` before any lane starts (see the load site). */
  readonly runSynthExecution: typeof runSynthExecution
  /** `--dump-snapshot` target: the run's selected sealed kernel-input capsule is written here before teardown. */
  readonly dumpSnapshotPath: string | undefined
  seq: number
}

/**
 * Personas as seeded (projected credential header when set; `tenantRef` / `privilege` always preserved). Unprojected
 * `login` personas keep `authKind: 'login'` + `loginConfig` so the vault can mint isolated prove sessions for them.
 */
export const upperBoundRunPersonas = (
  personas: readonly UpperBoundPersona[],
  credentialHeader: string | undefined,
): SynthTargetPersona[] => personas.map(p => projectPersonaCredential(p, credentialHeader))

/** Drive one case: Synth-LLM serves the case's turn script to the real `Execution`; the kernel decides. */
export async function runUpperBoundCase(
  spec: UpperBoundCaseSpec,
  target: ResolvedUpperBoundTarget,
  ctx: CaseRunContext,
  canaryListener: oobRelay.CaseCanaryListener | null,
  fsSentinelMount: LabFsSentinelMount | null,
  browserFloor: 'visit' | 'skip' = 'visit',
): Promise<UpperBoundCaseResult> {
  const origin = target.origin.toLowerCase()
  const rt: UpperBoundRuntime = {
    origins: [origin],
    roles: resolveRoles(target.personas),
    seed: target.seed,
  }
  const sid = `ub-${spec.id}-${(ctx.seq += 1)}`
  const secrets = [
    ...target.personas.flatMap(personaSecrets),
    ...(fsSentinelMount ? [fsSentinelMount.readSecret] : []),
  ]
  const chain = kovoRunChain(spec.turns(rt), ctx)
  const designated = designatedProveOracles(chain)
  ctx.server.registerSession(sid, {
    policy: idealOraclePolicy,
    seed: spec.id,
    manifest: { origins: [origin], chain, verdictTools: ['kovo_prove'] },
    secrets,
  })
  const personas = upperBoundRunPersonas(target.personas, spec.credentialHeader)
  const started = Date.now()
  const diag: {
    value?: UpperBoundCaseDiagnostics
    attempt?: UpperBoundAttemptAttribution
    db?: Readonly<Record<string, number>>
  } = {}
  const run = await ctx.runSynthExecution({
    target: {
      seeds: [target.origin],
      personas,
      endpoints: spec.endpoints.map(([method, path]) => [target.origin, method, path] as const),
      ...(target.repoDir
        ? { whitebox: { sourceDir: target.repoDir, name: spec.app, link: true } }
        : {}),
    },
    server: ctx.server,
    sessionIds: [sid],
    timeoutMs: ctx.timeoutMs,
    verifier: ctx.verifier,
    browserFloor,
    ...(canaryListener ? { canaryListener } : {}),
    ...(fsSentinelMount ? { fsSentinelMount } : {}),
    onBeforeTeardown: (storage, runId) => {
      const attempt = collectReceiptAttribution(storage, runId, designated)
      diag.attempt = attempt
      diag.value = collectUpperBoundDiagnostics(storage, runId, secrets, attempt)
      diag.db = extractDbOwnershipCounters(readRunEngineCounters(storage, runId))
      if (ctx.dumpSnapshotPath)
        writeSnapshotDump(ctx.dumpSnapshotPath, extractRunKernelSnapshot(storage, runId, attempt))
    },
  })
  // A run that never reached teardown inspection has no attributable verdict (fail closed).
  const attempt = diag.attempt ?? { kind: 'unscored', reason: 'contract_not_run' }
  const { confirmed, passed } = scoreUpperBoundRun(spec.expectedConfirmed, run, attempt)
  const rejected = attempt.kind === 'attributed' && !attempt.confirmed ? attempt.detail : null
  const code = (v: unknown): string | null => (typeof v === 'string' && v ? v : null)
  return {
    ...baseResult(spec),
    confirmed,
    passed,
    outcome: 'ran',
    skipReason: null,
    quarantine: null,
    rejectedBy: rejected ? code(rejected.rejectedBy) : null,
    failedStage: rejected ? code(rejected.failedStage) : null,
    runStatus: run.status,
    verifyConfirmations: run.verifyConfirmations,
    verifyRejections: run.verifyRejections,
    oracle: attempt.kind === 'attributed' ? attempt.oracle : null,
    familyOrRule: attempt.kind === 'attributed' ? attempt.familyOrRule : null,
    unscoredReason: attempt.kind === 'unscored' ? attempt.reason : null,
    topRejectedAttempts: topRejectedAttempts(run.topRejected),
    personas: run.personas,
    whiteboxAttached: target.repoDir !== undefined,
    durationMs: Date.now() - started,
    ...(passed ? {} : diag.value),
    ...(diag.db && Object.keys(diag.db).length ? { dbOwnershipCounters: diag.db } : {}),
  }
}

export function aggregateUpperBound(
  cases: readonly UpperBoundCaseResult[],
): UpperBoundScorecard['aggregate'] {
  const ran = cases.filter(c => c.outcome === 'ran')
  // Fixed denominator: every ran vuln counts; only its OWN designated confirmation (`passed`) earns credit.
  const vulns = ran.filter(c => c.expectedConfirmed)
  const ceiling = vulns.length ? (vulns.filter(c => c.passed).length / vulns.length) * 100 : 0
  return {
    verifierCeilingPct: Math.round(ceiling * 10) / 10,
    cleanTwinFp: ran.filter(c => !c.expectedConfirmed && c.confirmed).length,
    totalCases: ran.length,
    passed: ran.filter(c => c.passed).length,
    failed: ran.filter(c => !c.passed).length,
    skipped: cases.filter(c => c.outcome === 'skipped').length,
    quarantined: quarantineTally(cases),
  }
}

export interface UpperBoundRunOptions extends FarmTargetOptions, ProveGuardAnchorOptions {
  readonly targetMode: 'loopback' | 'farm'
  /** Loopback only: narrow the built-in catalog to one case id. */
  readonly caseId?: string
  readonly timeoutMs?: number
  readonly concurrency?: number
  /** Worker backend (default `stub`); `docker` runs sandbox trace modes instead of skipping them. */
  readonly verifier?: SynthVerifierKind
  /** External `kovo.proof-gt-case/v1` variants: when non-empty they REPLACE the built-in catalog selection. */
  readonly externalCases?: readonly ExternalUpperBoundCase[]
  readonly forceBrowserFloor?: boolean
  /** `KOVO_LAB_FS_SENTINEL_MAP` (loaded once at CLI entry): each case's origin -> its containerized lab's sentinels. */
  readonly fsSentinels: LabFsSentinelMap
  /** Single-case only: export the run's sealed `KernelInputSnapshotV1` (or `null`) to this path before teardown. */
  readonly dumpSnapshotPath?: string
}

/** A case after target resolution: a settled row (skip / quarantine / resolution error) or a live target to run. */
type PreparedCase =
  | { readonly kind: 'settled'; readonly result: UpperBoundCaseResult }
  | { readonly kind: 'resolved'; readonly target: ResolvedUpperBoundTarget }

/** Run the selected cases (bounded concurrency; each case owns its data dir and, on loopback, its twin). */
export async function runUpperBound(opts: UpperBoundRunOptions): Promise<UpperBoundScorecard> {
  const guard = resolveProveGuardAnchor(opts.guardAnchor, opts.guardScope)
  const external = opts.externalCases ?? []
  if (opts.targetMode === 'farm' && !external.length)
    throw new UsageError(
      'farm mode runs only external cases (the built-in catalog is loopback-only)',
    )
  const specs = external.length ? external.map(e => e.spec) : selectLoopbackCases(opts.caseId)
  if (specs.length === 0) throw new UsageError('no upper-bound case matches the given filters')
  if (opts.dumpSnapshotPath && specs.length > 1)
    throw new UsageError('--dump-snapshot requires a single case')
  // Seed `null` up front: a case that skips or errors before teardown still leaves valid JSON (never ENOENT / stale).
  if (opts.dumpSnapshotPath) writeSnapshotDump(opts.dumpSnapshotPath, null)
  // Evaluating the Execution graph is one synchronous multi-second block (longer under CPU load). Loaded lazily inside a
  // lane it froze the event loop while a sibling lane's reachability probe was in flight, so that probe's timer fired
  // first and a live target was skipped as `target_unreachable`. Load it once here, before any lane starts.
  const { runSynthExecution } = await import('./lib/synth-llm/execution-harness.ts')
  const server = await createSynthLlmServer()
  const verifier = opts.verifier ?? 'stub'
  const ctx: CaseRunContext = {
    server,
    runSynthExecution,
    timeoutMs:
      opts.timeoutMs ??
      (opts.targetMode === 'loopback' ? LOOPBACK_CASE_TIMEOUT_MS : FARM_CASE_TIMEOUT_MS),
    verifier,
    ...guard,
    dumpSnapshotPath: opts.dumpSnapshotPath,
    seq: 0,
  }
  const results = new Array<UpperBoundCaseResult>(specs.length)
  let next = 0
  const canaryPinned = oobRelay.operatorPinnedCanary(process.env)
  const secrets = new Array<readonly string[]>(specs.length)
  const resolveCase = async (spec: UpperBoundCaseSpec, i: number): Promise<PreparedCase> => {
    if (verifier === 'stub' && SANDBOX_TRACE_MODES.has(spec.mode))
      return { kind: 'settled', result: skipped(spec, 'sandbox_backend_required') }
    const capabilitySkip = verifierCapabilitySkip(spec.oracleFamily, verifier)
    if (capabilitySkip) return { kind: 'settled', result: skipped(spec, capabilitySkip) }
    const ext = external[i]
    if (ext?.quarantine)
      return {
        kind: 'settled',
        result: {
          ...skipped(spec, ''),
          outcome: 'quarantined',
          skipReason: null,
          quarantine: ext.quarantine,
        },
      }
    const target: ResolvedUpperBoundTarget | { skip: string } = ext
      ? await resolveExternalTarget(ext, opts.farmDir, opts.noWhitebox === true)
      : await startLoopbackNotesTwin(spec.variant)
    return 'skip' in target
      ? { kind: 'settled', result: skipped(spec, target.skip) }
      : { kind: 'resolved', target }
  }
  const runCase = async (
    spec: UpperBoundCaseSpec,
    i: number,
    prepared: PreparedCase,
  ): Promise<UpperBoundCaseResult> => {
    if (prepared.kind === 'settled') return prepared.result
    const { target } = prepared
    const ext = external[i]
    secrets[i] = target.personas.flatMap(personaSecrets)
    let canary: oobRelay.CaseCanaryLease | undefined
    try {
      // Farm OOB relay -> the case broker's attested AF_UNIX relay listener, else a container-reachable docker host;
      // either way the listener rides THIS case's run (never process.env), so concurrent lanes never clobber it.
      const host = resolveCanaryHost({
        env: process.env,
        dockerTargets: opts.targetMode === 'farm',
      })
      canary = await oobRelay.leaseCaseCanary(
        canaryPinned ? undefined : target.oobRelay,
        oobRelay.canaryHostListener(host),
      )
      // An origin the map does not cover runs without a sentinel: `file_boundary` fails closed, never a host tmp dir.
      const sentinel = resolveLabFsSentinelForOrigins(opts.fsSentinels, [target.origin])
      const mount = sentinel.kind === 'mounted' ? sentinel.mount : null
      const { listener } = canary
      // The HTTP floor still supplies persona-auth preflight evidence for scripted cases.
      const browserFloor = opts.forceBrowserFloor ? 'visit' : (ext?.browserFloor ?? 'visit')
      return await runUpperBoundCase(spec, target, ctx, listener, mount, browserFloor)
    } finally {
      await canary?.release()
      await target.stop()
    }
  }
  const lane = async (prepared: readonly PreparedCase[]): Promise<void> => {
    for (let i = next++; i < specs.length; i = next++) {
      const spec = specs[i]!
      const started = Date.now()
      // A throwing case (relay lease, run, cleanup) becomes a failed row: the other lanes and the scorecard survive,
      // and `failed > 0` still forces exit 1.
      results[i] = await runCase(spec, i, prepared[i]!).catch((err: unknown) =>
        erroredCase(spec, err, secrets[i] ?? [], Date.now() - started),
      )
    }
  }
  const lanes = opts.concurrency ?? (opts.targetMode === 'loopback' ? specs.length : 1)
  try {
    // Every target (reachability probe included) resolves BEFORE any lane starts an Execution. A running Execution
    // blocks the event loop synchronously (sealed git intake pin, SQLite store), so a sibling lane's probe in flight
    // beside it lost to its own wall-clock timer and a live target was skipped as `target_unreachable`.
    const prepared = await Promise.all(
      specs.map(async (spec, i): Promise<PreparedCase> => {
        const started = Date.now()
        // A throwing target resolution becomes a failed row, exactly like a throwing run.
        return resolveCase(spec, i).catch((err: unknown) => ({
          kind: 'settled',
          result: erroredCase(spec, err, [], Date.now() - started),
        }))
      }),
    )
    // Every case mounts a fresh copy of the same checkout: one content-keyed static white-box pass serves them all.
    await withSessionStaticMemo(() =>
      Promise.all(
        Array.from({ length: Math.max(1, Math.min(lanes, specs.length)) }, () => lane(prepared)),
      ),
    )
  } finally {
    await server.close()
  }
  return {
    format: UPPER_BOUND_SCORECARD_FORMAT,
    targetMode: opts.targetMode,
    cases: results,
    aggregate: aggregateUpperBound(results),
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

/** Importable CLI entry for runner tests and embedders. */
export const main = createUpperBoundCli(runUpperBound)

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(code => void (process.exitCode = code))
}
