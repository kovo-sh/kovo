#!/usr/bin/env node
/**
 * Oracle Upper-Bound Verifier Runner (`$0` LLM, defensive QA verifier-ceiling measurement).
 *
 * Serves each case's deterministic turn script (`upper-bound-cases.ts` / `upper-bound-nonauthz-cases.ts`) via
 * `SynthLlmServer` to the REAL `Execution` and untouched confirmation kernel (verdicts come only from the kernel).
 *
 *   npx tsx scripts/oracle-upper-bound.ts --mode loopback [--pilot] [--case <id>] [--out <json>]
 *   npx tsx scripts/oracle-upper-bound.ts --farm-dir ~/warm-farm [--pilot] [--app <app>] [--case <id>] [--out <json>]
 *     [--verifier stub|docker] [--suite authz|non-authz|all] [--no-whitebox]
 *     (`stub` skips sandbox trace modes B/D and `browser_exec` routes; `docker` = worker image + real Chromium)
 *     [--guard-anchor <relPath:line> [--guard-scope target|sibling]]
 *   npx tsx scripts/oracle-upper-bound.ts --target-url <origin> --personas <personas.json> --case <id>
 *   npx tsx scripts/oracle-upper-bound.ts --external-case <gt-case.json> [--external-case ...] [--concurrency <n>]
 *     [--farm-dir ~/warm-farm] [--no-whitebox]  (farm OOB relay from `<farmDir>/state/<app>/farm.json`, else the
 *     personas file's state dir; white-box: the case's `repoDir`, else `<farmDir>/repos/<app>[-clean]` as in farm mode)
 *     (external `kovo.proof-gt-case/v1` cases replace the built-in catalog: `upper-bound-external-case.ts`)
 *
 * Exit codes: 0 >= 1 case ran and every ran case matched `expectedConfirmed`; 1 mismatch / clean-twin FP / error /
 * zero ran cases (all skipped: unreachable farm, missing state); 2 usage error.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import {
  kovoRunChain,
  resolveProveGuardAnchor,
  type ProveGuardAnchorOptions,
} from './lib/kovo-run-prove-script.ts'
import {
  collectUpperBoundDiagnostics,
  scrubDiagnosticText,
  topRejectedAttempts,
  UPPER_BOUND_DETAIL_MAX_CHARS,
  type UpperBoundCaseDiagnostics,
} from './lib/upper-bound-diagnostics.ts'
import { NONAUTHZ_UPPER_BOUND_CASES } from './lib/upper-bound-nonauthz-cases.ts'
import * as oobRelay from './lib/upper-bound-oob-relay.ts'
import {
  collectReceiptAttribution,
  designatedProveOracles,
  ExternalCaseError,
  farmStateDir,
  loadExternalCases,
  resolveExternalOobRelay,
  resolveExternalRepoDir,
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
  loadLabFsSentinelMap,
  resolveLabFsSentinelForOrigins,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import type {
  SynthExecutionResult,
  SynthPersonaSnapshot,
  SynthTargetPersona,
  SynthVerifierKind,
} from './lib/synth-llm/execution-harness.ts'
import { idealOraclePolicy } from './lib/synth-llm/policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from './lib/synth-llm/server.ts'
import { startLoopbackNotesTwin } from './lib/upper-bound-loopback-twin.ts'
import { verifierCapabilitySkip } from './lib/upper-bound-runtime-capabilities.ts'
import {
  SANDBOX_TRACE_MODES,
  selectUpperBoundCases,
  type UpperBoundCaseSpec,
  type UpperBoundRoles,
  type UpperBoundRuntime,
  type UpperBoundTargetKind,
} from './lib/upper-bound-cases.ts'

export { parseFarmPersonas, projectPersonaCredential, resolveRoles, type UpperBoundPersona }
export { startLoopbackNotesTwin }

/** Farm reachability probe wall-clock (one GET of the target origin before a case runs). */
const REACHABILITY_PROBE_TIMEOUT_MS = 3_000
/** Per-case run wall-clock defaults (`--timeout-ms` overrides): hermetic loopback twin vs warm-farm app. */
const LOOPBACK_CASE_TIMEOUT_MS = 20_000
const FARM_CASE_TIMEOUT_MS = 180_000

export const UPPER_BOUND_SCORECARD_FORMAT = 'kovo-upper-bound-scorecard-v1'

/**
 * Upper-bound catalog suite. `authz` is the historical default (unchanged for every existing caller); `non-authz`
 * selects only `scripts/lib/upper-bound-nonauthz-cases.ts`; `all` runs both.
 */
export type UpperBoundSuite = 'authz' | 'non-authz' | 'all'
export const UPPER_BOUND_SUITES: readonly UpperBoundSuite[] = Object.freeze([
  'authz',
  'non-authz',
  'all',
])

export interface UpperBoundSuiteFilter {
  readonly suite?: UpperBoundSuite
  readonly caseId?: string
  readonly app?: string
  readonly target: UpperBoundTargetKind
  /** Restrict the AuthZ farm catalog to the 16-case pilot (non-AuthZ cases are a separate suite). */
  readonly pilotOnly?: boolean
}

/**
 * Cases for one runner invocation across the selected suite. Backwards compatible: omitting `suite` (or passing
 * `authz`) returns exactly `selectUpperBoundCases(...)`.
 */
export function selectUpperBoundSuiteCases(filter: UpperBoundSuiteFilter): UpperBoundCaseSpec[] {
  const suite = filter.suite ?? 'authz'
  const authz =
    suite === 'non-authz'
      ? []
      : selectUpperBoundCases({
          target: filter.target,
          ...(filter.caseId ? { caseId: filter.caseId } : {}),
          ...(filter.app ? { app: filter.app } : {}),
          ...(filter.pilotOnly ? { pilotOnly: true } : {}),
        })
  if (suite === 'authz') return authz
  const nonauthz = NONAUTHZ_UPPER_BOUND_CASES.filter(
    c =>
      c.target === filter.target &&
      (!filter.caseId || c.id === filter.caseId) &&
      (!filter.app || c.app === filter.app),
  )
  return [...authz, ...nonauthz]
}

class UsageError extends Error {}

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
  readonly outcome: 'ran' | 'skipped'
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
  }
}

// ---------------------------------------------------------------------------------------------
// Warm-farm target resolution (`state/<app>[-clean]/{farm.json,personas.json}`)
// ---------------------------------------------------------------------------------------------

/** Keys stripped from the farm seed before it reaches a turn-script generator (credential material). */
const SEED_SECRET_KEYS: ReadonlySet<string> = new Set([
  'credential',
  'session_sign_in',
  'secret',
  'token',
  'password',
  'cookie',
])

function scrubSeed(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scrubSeed)
  if (value === null || typeof value !== 'object') return value
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(value as Record<string, unknown>))
    if (!SEED_SECRET_KEYS.has(k.toLowerCase())) out[k] = scrubSeed(v)
  return out
}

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

/** Resolve a farm target for `spec`, or a structured skip reason (never a thrown kernel-side failure). */
export async function resolveFarmTarget(
  spec: UpperBoundCaseSpec,
  opts: FarmTargetOptions,
): Promise<ResolvedUpperBoundTarget | { skip: string }> {
  const stateDir = opts.farmDir ? farmStateDir(opts.farmDir, spec) : null
  const farmFile = stateDir ? join(stateDir, 'farm.json') : null
  const farm =
    farmFile && existsSync(farmFile) ? (readJson(farmFile) as Record<string, unknown>) : null
  const personasFile = opts.personasFile ?? (stateDir ? join(stateDir, 'personas.json') : null)
  if (!personasFile || !existsSync(personasFile)) return { skip: 'farm_state_missing' }
  const origin = opts.targetUrl ?? (typeof farm?.origin === 'string' ? farm.origin : null)
  if (!origin) return { skip: 'target_origin_missing' }
  if (!(await reachable(origin))) return { skip: 'target_unreachable' }
  const repoDir = resolveFarmRepoDir(spec, opts)
  const relay = opts.targetUrl ? null : oobRelay.resolveFarmOobRelay(stateDir, farm)
  return {
    origin: new URL(origin).origin,
    personas: parseFarmPersonas(readJson(personasFile)),
    seed: (scrubSeed(farm?.personaSeed ?? {}) ?? {}) as Record<string, unknown>,
    ...(repoDir ? { repoDir } : {}),
    ...(relay ? { oobRelay: relay } : {}),
    stop: async () => undefined,
  }
}

/**
 * Resolve an external `kovo.proof-gt-case/v1` variant (origin, personas, per-case OOB relay, and the farm's white-box
 * `repos/<app>[-clean]` tree exactly as farm mode attaches it), or a structured skip.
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

/**
 * Fail-closed causal scoring over a fixed denominator: `complete` + an attributed designated verdict are required
 * (an unscored case fails, never drops out). A vuln case passes only when ITS designated `kovo_prove` confirmed; a
 * clean twin passes only when its declared contract ran and was rejected. `confirmed` is ANY run confirmation (floor
 * probes included), so a clean-side confirmation of any origin is an unconditional FP veto (`cleanTwinFp`).
 */
export function scoreUpperBoundRun(
  expectedConfirmed: boolean,
  run: Pick<SynthExecutionResult, 'status' | 'confirmed' | 'verifyConfirmations'>,
  attempt: UpperBoundAttemptAttribution,
): { confirmed: boolean; passed: boolean } {
  const confirmed = Math.max(run.confirmed, run.verifyConfirmations) > 0
  if (run.status !== 'complete' || attempt.kind === 'unscored') return { confirmed, passed: false }
  return { confirmed, passed: expectedConfirmed ? attempt.confirmed : !confirmed }
}

/** Drive one case: Synth-LLM serves the case's turn script to the real `Execution`; the kernel decides. */
export async function runUpperBoundCase(
  spec: UpperBoundCaseSpec,
  target: ResolvedUpperBoundTarget,
  ctx: CaseRunContext,
  canaryListener: oobRelay.CaseCanaryListener | null,
  fsSentinelMount: LabFsSentinelMount | null,
): Promise<UpperBoundCaseResult> {
  const { runSynthExecution } = await import('./lib/synth-llm/execution-harness.ts')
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
  const diag: { value?: UpperBoundCaseDiagnostics; attempt?: UpperBoundAttemptAttribution } = {}
  const run = await runSynthExecution({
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
    ...(canaryListener ? { canaryListener } : {}),
    ...(fsSentinelMount ? { fsSentinelMount } : {}),
    onBeforeTeardown: (storage, runId) => {
      const attempt = collectReceiptAttribution(storage, runId, designated)
      diag.attempt = attempt
      diag.value = collectUpperBoundDiagnostics(storage, runId, secrets, attempt)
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
    skipped: cases.length - ran.length,
  }
}

export interface UpperBoundRunOptions extends FarmTargetOptions, ProveGuardAnchorOptions {
  readonly targetMode: 'loopback' | 'farm'
  /** Catalog suite (default `authz`: the historical behavior). */
  readonly suite?: UpperBoundSuite
  readonly caseId?: string
  readonly app?: string
  readonly pilotOnly?: boolean
  readonly timeoutMs?: number
  readonly concurrency?: number
  /** Worker backend (default `stub`); `docker` runs sandbox trace modes instead of skipping them. */
  readonly verifier?: SynthVerifierKind
  /** External `kovo.proof-gt-case/v1` variants: when non-empty they REPLACE the built-in catalog selection. */
  readonly externalCases?: readonly ExternalUpperBoundCase[]
  /** `KOVO_LAB_FS_SENTINEL_MAP` (loaded once at CLI entry): each case's origin -> its containerized lab's sentinels. */
  readonly fsSentinels: LabFsSentinelMap
}

/** Run the selected cases (bounded concurrency; each case owns its data dir and, on loopback, its twin). */
export async function runUpperBound(opts: UpperBoundRunOptions): Promise<UpperBoundScorecard> {
  const guard = resolveProveGuardAnchor(opts.guardAnchor, opts.guardScope)
  const external = opts.externalCases ?? []
  const specs = external.length
    ? external.map(e => e.spec)
    : selectUpperBoundSuiteCases({
        target: opts.targetMode,
        ...(opts.suite ? { suite: opts.suite } : {}),
        ...(opts.caseId ? { caseId: opts.caseId } : {}),
        ...(opts.app ? { app: opts.app } : {}),
        pilotOnly: opts.pilotOnly ?? false,
      })
  if (specs.length === 0) throw new UsageError('no upper-bound case matches the given filters')
  const server = await createSynthLlmServer()
  const verifier = opts.verifier ?? 'stub'
  const ctx: CaseRunContext = {
    server,
    timeoutMs:
      opts.timeoutMs ??
      (opts.targetMode === 'loopback' ? LOOPBACK_CASE_TIMEOUT_MS : FARM_CASE_TIMEOUT_MS),
    verifier,
    ...guard,
    seq: 0,
  }
  const results = new Array<UpperBoundCaseResult>(specs.length)
  let next = 0
  const canaryPinned = oobRelay.operatorPinnedCanary(process.env)
  const secrets = new Array<readonly string[]>(specs.length)
  const runCase = async (spec: UpperBoundCaseSpec, i: number): Promise<UpperBoundCaseResult> => {
    if (verifier === 'stub' && SANDBOX_TRACE_MODES.has(spec.mode))
      return skipped(spec, 'sandbox_backend_required')
    const capabilitySkip = verifierCapabilitySkip(spec.oracleFamily, verifier)
    if (capabilitySkip) return skipped(spec, capabilitySkip)
    const ext = external[i]
    const target: ResolvedUpperBoundTarget | { skip: string } = ext
      ? await resolveExternalTarget(ext, opts.farmDir, opts.noWhitebox === true)
      : opts.targetMode === 'loopback'
        ? await startLoopbackNotesTwin(spec.variant)
        : await resolveFarmTarget(spec, opts)
    if ('skip' in target) return skipped(spec, target.skip)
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
      return await runUpperBoundCase(spec, target, ctx, canary.listener, mount)
    } finally {
      await canary?.release()
      await target.stop()
    }
  }
  const lane = async (): Promise<void> => {
    for (let i = next++; i < specs.length; i = next++) {
      const spec = specs[i]!
      const started = Date.now()
      // A throwing case (target resolution, relay lease, run, cleanup) becomes a failed row: the other lanes and the
      // scorecard survive, and `failed > 0` still forces exit 1.
      results[i] = await runCase(spec, i).catch((err: unknown) =>
        erroredCase(spec, err, secrets[i] ?? [], Date.now() - started),
      )
    }
  }
  const lanes = opts.concurrency ?? (opts.targetMode === 'loopback' ? specs.length : 1)
  try {
    await Promise.all(Array.from({ length: Math.max(1, Math.min(lanes, specs.length)) }, lane))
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

const expandHome = (p: string): string =>
  p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p

function positiveInt(raw: string | undefined, flag: string): number | undefined {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0) throw new UsageError(`${flag} must be a positive integer`)
  return n
}

function cliGuardAnchor(
  rawAnchor: string | undefined,
  rawScope: string | undefined,
): ProveGuardAnchorOptions {
  try {
    return resolveProveGuardAnchor(rawAnchor, rawScope)
  } catch (err) {
    throw new UsageError((err as Error).message)
  }
}

/** CLI entry; returns the exit code. `write` receives the scorecard JSON (one line). */
export async function main(
  argv: readonly string[],
  write = (l: string) => void process.stdout.write(l),
): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: false,
      options: {
        case: { type: 'string' },
        app: { type: 'string' },
        suite: { type: 'string' },
        pilot: { type: 'boolean' },
        mode: { type: 'string' },
        'target-url': { type: 'string' },
        'farm-dir': { type: 'string' },
        personas: { type: 'string' },
        out: { type: 'string' },
        'timeout-ms': { type: 'string' },
        concurrency: { type: 'string' },
        verifier: { type: 'string' },
        'no-whitebox': { type: 'boolean' },
        'guard-anchor': { type: 'string' },
        'guard-scope': { type: 'string' },
        'external-case': { type: 'string', multiple: true },
      },
    })
    const mode = values.mode ?? 'farm'
    if (mode !== 'loopback' && mode !== 'farm')
      throw new UsageError(`--mode must be loopback|farm (got '${mode}')`)
    const suite = (values.suite ?? 'authz') as UpperBoundSuite
    if (!UPPER_BOUND_SUITES.includes(suite))
      throw new UsageError(
        `--suite must be ${UPPER_BOUND_SUITES.join('|')} (got '${values.suite}')`,
      )
    const verifier = values.verifier ?? 'stub'
    if (verifier !== 'stub' && verifier !== 'docker')
      throw new UsageError(`--verifier must be stub|docker (got '${verifier}')`)
    const guard = cliGuardAnchor(values['guard-anchor'], values['guard-scope'])
    const farmDir = values['farm-dir'] ? resolve(expandHome(values['farm-dir'])) : undefined
    const personasFile = values.personas ? resolve(expandHome(values.personas)) : undefined
    // Any invalid external case is an `ExternalCaseError` -> usage error (exit 2).
    const externalCases = loadExternalCases(
      (values['external-case'] ?? []).map(f => resolve(expandHome(f))),
      { targetUrl: values['target-url'], personasFile },
    )
    // `--farm-dir` stays legal: it resolves each external case's farm OOB relay (`resolveExternalOobRelay`).
    const catalogFlags = values.case || values.app || values.suite !== undefined || values.pilot
    if (externalCases.length && (mode !== 'farm' || catalogFlags))
      throw new UsageError(
        '--external-case cannot combine with --mode loopback / --case / --app / --suite / --pilot',
      )
    if (
      mode === 'farm' &&
      !externalCases.length &&
      !farmDir &&
      !(values['target-url'] && personasFile)
    )
      throw new UsageError(
        'farm mode needs --farm-dir <dir> or --target-url <url> --personas <file>',
      )
    if (
      mode === 'farm' &&
      values['target-url'] &&
      !externalCases.length &&
      !values.case &&
      !values.app
    )
      throw new UsageError('--target-url points at ONE app: pass --case <id> or --app <app>')
    // Harness data dirs use resolveKovoTmpDir(); also pin os.tmpdir() for any in-process scratch (never /tmp).
    // Consumed (deleted from env) before any case so no worker sandbox inherits the descriptor paths.
    const fsSentinels = loadLabFsSentinelMap(process.env)
    const scratch = resolveKovoTmpDir(process.env)
    process.env.TMPDIR = scratch
    process.env.KOVO_TMPDIR = scratch
    const timeoutMs = positiveInt(values['timeout-ms'], '--timeout-ms')
    const concurrency = positiveInt(values.concurrency, '--concurrency')
    const scorecard = await runUpperBound({
      targetMode: mode,
      suite,
      ...(values.case ? { caseId: values.case } : {}),
      ...(values.app ? { app: values.app } : {}),
      pilotOnly: values.pilot === true,
      ...(farmDir ? { farmDir } : {}),
      ...(values['target-url'] ? { targetUrl: values['target-url'] } : {}),
      ...(personasFile ? { personasFile } : {}),
      ...(values['no-whitebox'] === true ? { noWhitebox: true } : {}),
      ...(timeoutMs ? { timeoutMs } : {}),
      ...(concurrency ? { concurrency } : {}),
      ...(externalCases.length ? { externalCases } : {}),
      fsSentinels,
      ...guard,
      verifier,
    })
    const doc = JSON.stringify(scorecard)
    if (values.out) writeFileSync(resolve(values.out), `${doc}\n`, { mode: 0o600 })
    write(`${doc}\n`)
    // Never green on an empty run: a farm where every case skipped (unreachable / missing state) exits 1.
    const { failed, cleanTwinFp, totalCases } = scorecard.aggregate
    return totalCases > 0 && failed === 0 && cleanTwinFp === 0 ? 0 : 1
  } catch (error) {
    const err = error as Error & { code?: string }
    const usage =
      error instanceof UsageError ||
      error instanceof ExternalCaseError ||
      Boolean(err.code?.startsWith('ERR_PARSE_ARGS'))
    process.stderr.write(
      `oracle-upper-bound: ${usage ? '' : `${err.name}: `}${String(err.message).slice(0, 240)}\n`,
    )
    return usage ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(code => void (process.exitCode = code))
}
