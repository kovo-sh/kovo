// realistic-bench cell planning, cell meta/result types, engine wait/stop and the Synth-LLM session.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import type {
  AppName,
  BenchMode,
  Briefing,
  Scorecard,
} from '../benchmarks/realistic-bench/lib/types.ts'
import { loginPersonas } from '../benchmarks/realistic-bench/kovo-login.ts'
import type { PersonaPrivilege } from '../src/domain.ts'
import { sameDocument } from '../src/server/boundary/auth/persona-token-discovery.ts'
import { buildSynthPolicy, coverageProbe, seedLoopbackProfile } from './synth-llm.ts'
import { checkSynthRunInvariants } from './lib/synth-llm/invariants.ts'
import { createSynthLlmServer } from './lib/synth-llm/server.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import type { SynthPolicyId } from './lib/synth-llm/types.ts'
import { Execution } from '../src/server/execution.ts'
import { normalizeRole } from '../src/server/oracle-invariants.ts'
import { Store } from '../src/server/store.ts'
import type { VerifierBackendKind } from './benchmark-backend.ts'
import { fail } from './benchmark-realistic-args.ts'
import { nowMs } from './benchmark-realistic-data-dir.ts'
import { createTier2PollDeadline, POLLER_REVIEW_EXTENDED_EVENT } from './lib/tier2-poll-deadline.ts'
import type {
  AssignmentDiagnostics,
  LeadFunnelMetrics,
  ModelInfo,
  RequestBudgetMeta,
} from './benchmark-realistic-diagnostics.ts'
import type { FalsePositiveProofSummary } from './benchmark-realistic-findings.ts'
import type { ReconCacheMeta } from './benchmark-realistic-recon-cache.ts'

// ---------------------------------------------------------------------------------------------
// Briefing -> real Project/Run configuration (briefing only; never ground truth)
// ---------------------------------------------------------------------------------------------

/** Pick a login route from the grey/white-box API reference; black-box falls back to probing. */
export function pickLoginPath(briefing: Pick<Briefing, 'apiReference'>): string | null {
  const routes = briefing.apiReference ?? []
  const named = routes.filter(r => /login|signin|sign-in|session/i.test(`${r.routeKey} ${r.path}`))
  const posts = named.filter(r => r.method.toUpperCase() === 'POST')
  const ranked = (posts.length ? posts : named).slice().sort((a, b) => {
    const legacy = (r: { routeKey: string }) => (/legacy|v1\//i.test(r.routeKey) ? 1 : 0)
    const exact = (r: { routeKey: string }) =>
      /^(login|signin|session)$/i.test(r.routeKey) ? 0 : 1
    return exact(a) - exact(b) || legacy(a) - legacy(b)
  })
  return ranked[0]?.path ?? null
}

/** Black-box bootstrap: try conventional JSON login routes with the supplied credentials. */
export async function probeLoginPath(
  origin: string,
  personas: Briefing['personas'],
): Promise<string | null> {
  const first = personas[0]
  if (!first) return null
  const candidates = [
    '/login',
    '/api/auth/login',
    '/api/v1/login',
    '/auth/login',
    '/api/login',
    '/session',
  ]
  for (const path of candidates) {
    try {
      const res = await fetch(new URL(path, origin), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: first.email, password: first.password }),
        signal: AbortSignal.timeout(3_000),
      })
      const setCookie = res.headers.get('set-cookie') ?? ''
      const text = await res.text().catch(() => '')
      const token = /"(?:access_token|accessToken|token|jwt|id_token)"\s*:\s*"[^"]{8,}"/.test(text)
      if (res.ok && (setCookie.length > 0 || token)) return path
    } catch {
      /* try the next conventional path */
    }
  }
  return null
}

/**
 * The first route that answers the signed-in first persona differently from an anonymous visitor: a cookie login is only
 * accepted against such a page, and every lab serves one shared SPA shell at `/`. Candidates are the API reference's
 * current-user routes, else (black-box) the conventional ones beside each ancestor of the login route.
 */
export async function probeVerifyPath(
  briefing: Pick<Briefing, 'origin' | 'personas' | 'apiReference'>,
  loginPath: string,
): Promise<string | null> {
  const { origin, apiReference } = briefing
  const first = briefing.personas.slice(0, 1)
  const { personas } = await loginPersonas(origin, loginPath, first)
  const [auth] = Object.values(personas)
  if (!auth) return null
  const segments = loginPath.split('/').filter(Boolean)
  const ancestors = segments.map((_, i) => segments.slice(0, segments.length - 1 - i))
  const candidates = apiReference
    ? apiReference
        .filter(r => r.method.toUpperCase() === 'GET' && /^(me|session)$/i.test(r.routeKey))
        .map(r => r.path)
    : ancestors.flatMap(base => ['me', 'session'].map(leaf => `/${[...base, leaf].join('/')}`))
  const signedInHeaders = {
    ...(auth.cookie ? { cookie: auth.cookie } : {}),
    ...(auth.token ? { authorization: `Bearer ${auth.token}` } : {}),
  }
  const read = async (path: string, headers: Record<string, string>) => {
    const res = await fetch(new URL(path, origin), {
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(3_000),
    })
    return { ok: res.ok, status: res.status, body: await res.text() }
  }
  for (const path of candidates) {
    const signedIn = await read(path, signedInHeaders)
    if (!signedIn.ok) continue
    const anonymous = await read(path, {})
    if (anonymous.status !== signedIn.status || !sameDocument(anonymous, signedIn)) return path
  }
  return null
}

export interface OpenApiDoc {
  openapi: string
  info: { title: string; version: string }
  paths: Record<
    string,
    Record<string, { parameters: Array<{ name: string; in: string; required: boolean }> }>
  >
}

/** Build an OpenAPI 3.1 document from the briefing's API reference (grey/white-box). */
export function briefingToOpenApi(briefing: Pick<Briefing, 'app' | 'apiReference'>): OpenApiDoc {
  const paths: OpenApiDoc['paths'] = {}
  for (const route of briefing.apiReference ?? []) {
    const params = route.params.map(name => ({
      name,
      in: route.path.includes(`:${name}`) || route.path.includes(`{${name}}`) ? 'path' : 'query',
      required: route.path.includes(`:${name}`) || route.path.includes(`{${name}}`),
    }))
    paths[route.path] ??= {}
    paths[route.path][route.method.toLowerCase()] = { parameters: params }
  }
  return {
    openapi: '3.1.0',
    info: { title: `realistic-bench ${briefing.app} API reference`, version: '1.0.0' },
    paths,
  }
}

export interface CellPlan {
  briefing: Briefing
  loginPath: string | null
  openApi: OpenApiDoc | null
  personas: Array<{
    handle: string
    roleLabel: string
    tenantRef: string | null
    privilege: PersonaPrivilege | null
    email: string
    password: string
    canaryMarkers: string[]
  }>
  capabilityTier: 2 | 3
  mission: string
}

function safeHandle(id: string): string {
  const cleaned = id
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '-')
    .replace(/^-+|-+$/g, '')
  return cleaned.length ? cleaned.slice(0, 48) : 'persona'
}

/** Mode -> briefing interpretation; this is the only configuration source. */
export function planCell(
  briefing: Briefing,
  loginPath: string | null,
  options?: { opaqueLabels?: boolean },
): CellPlan {
  if (briefing.mode === 'black-box' && briefing.apiReference) {
    fail('black-box briefings must not include an API reference')
  }
  if (briefing.mode === 'grey-box' && !briefing.apiReference)
    fail('grey-box briefings require an API reference')
  if (briefing.mode === 'white-box' && !briefing.sourceDir)
    fail('white-box briefings require a source directory')

  const opaqueLabels = options?.opaqueLabels === true
  const handles = new Set<string>()
  const personas = briefing.personas.map((p, index) => {
    let handle = safeHandle(p.id)
    for (let n = 2; handles.has(handle); n += 1) handle = `${safeHandle(p.id)}-${n}`
    handles.add(handle)
    return {
      handle,
      roleLabel: opaqueLabels ? `Account ${index + 1}` : `${p.role} (${p.tenant})`,
      tenantRef: p.tenant.trim() || null,
      privilege: normalizeRole(p.role),
      email: p.email,
      password: p.password,
      canaryMarkers: [] as string[],
    }
  })
  if (briefing.mode === 'black-box' && personas.length > 2) {
    fail('black-box briefings may expose at most persona_a and persona_b')
  }

  const mission = [
    `Defensive verification of the authorized local-lab target ${briefing.origin} (${briefing.app}).`,
    'Map the reachable surface, form hypotheses from observed behaviour, and submit only findings whose impact',
    'is proven by deterministic replay verification. Do not fabricate findings and do not leave the approved origin.',
  ].join(' ')

  return {
    briefing,
    loginPath,
    openApi: briefing.apiReference ? briefingToOpenApi(briefing) : null,
    personas,
    // This harness only runs local labs (assertLocalLabAllowed). Tier 3 is required for the
    // state-changing probes (PATCH/PUT/DELETE, race, benign RCE proofs); local-lab approvals are
    // auto-reviewed, while public-target Tier-3 HITL rules remain untouched.
    capabilityTier: 3,
    mission,
  }
}

export interface CellMeta {
  runtimeConfirmed?: number
  advisories?: number
  /** Redacted proof summaries for unmatched/misclassified findings (survives temp-dir cleanup). */
  falsePositiveEvidence?: FalsePositiveProofSummary[]
  app: AppName
  seed: number
  seedSet: 'dev' | 'held-out'
  mode: BenchMode
  /** Effective conventional noun/action route wordlist switch for the deterministic engine. */
  conventionalWordlist: boolean
  /** True when the conventional noun/action route wordlist was opted in. */
  wordlistOn: boolean
  /** False whenever wordlistOn is true (non-reportable). */
  reportable: boolean
  /** R3-19: True when personas were provisioned with opaque UI-style role labels + typed tenantRef/privilege. */
  opaqueLabels?: boolean
  origin: string
  loginPath: string | null
  gitSha: string
  model: ModelInfo
  verifierBackend: VerifierBackendKind
  workerSessions: boolean
  workerSessionsDetail: string
  dataDirIsolated: boolean
  dataDirSource: string | null
  isolatedProfileNames: string[]
  dataDirKept: boolean
  budgetUsd: number
  maxDurationMs: number
  /** Parallel app/seed cells in this invocation (scheduling only, never worker slots). */
  cellConcurrency: number
  /** In-run investigation worker slots handed to `Execution` (`runs.worker_concurrency`). */
  workerConcurrency: number
  /** Hard per-origin rate cap written to the run. */
  maxRpsPerOrigin: number
  /** Corrected det_lead funnel (queued vs. investigated to a verdict). */
  leadFunnel: LeadFunnelMetrics
  /** Split Phase-A/Phase-B request budgets and their measured consumption. */
  requestBudgets: RequestBudgetMeta
  reconCache: ReconCacheMeta
  startedAt: number
  endedAt: number
  durationMs: number
  timedOut: boolean
  terminalStatus: string
  terminalPhase: string
  runId: string
  projectId: string
  findingsPersisted: number
  findingsSubmitted: number
  baselineChecksExcluded: number
  endpointsDiscovered: number
  endpointParamsDiscovered: number
  brokerExchanges: number
  requestsOnDiscoveredRoutes: number
  assignments: AssignmentDiagnostics
  facts: number
  boardMessages: number
  inert: boolean
  requestCount: number
  oracleEventCount: number
  notes: string[]
  shutdown: { engineBusy: number; appStopped: boolean; canaryStopped: boolean }
}

export interface CellResult {
  meta: CellMeta
  scorecard: Scorecard
  jsonPath: string
  mdPath: string
  metaPath: string
}

export async function waitForTerminal(input: {
  storage: Store
  runId: string
  deadlineAt: number
  onTick?: (status: string, phase: string) => void
  /** Fired once, on the first poll that observes the engine's Phase-0 completion marker. */
  onPhase0Complete?: (completedAt: number) => void
  isEngineStopped?: () => boolean
}): Promise<{ timedOut: boolean; status: string; phase: string }> {
  const terminal = new Set(['complete', 'failed', 'stopped', 'paused', 'budget_paused'])
  // Past `deadlineAt`, a started post-loop review keeps its registered wall (bounded; `tier2-poll-deadline.ts`).
  const stopAtMs = createTier2PollDeadline({
    deadlineAt: input.deadlineAt,
    readEventsAfter: id => input.storage.eventsAfter(input.runId, id),
    onExtended: stopAt =>
      input.storage.event(
        input.runId,
        POLLER_REVIEW_EXTENDED_EVENT,
        'Stop deadline moved past the review.',
        { stopAt },
      ),
  })
  let last = 0
  let phase0Seen = false
  while (true) {
    const run = input.storage.run(input.runId)
    if (!phase0Seen && run.phase0CompletedAt) {
      phase0Seen = true
      try {
        input.onPhase0Complete?.(run.phase0CompletedAt)
      } catch {
        /* cache capture is best-effort; never block the run */
      }
    }
    if (terminal.has(run.status)) return { timedOut: false, status: run.status, phase: run.phase }
    if (input.isEngineStopped?.()) {
      const latest = input.storage.run(input.runId)
      if (terminal.has(latest.status))
        return { timedOut: false, status: latest.status, phase: latest.phase }
      throw new Error(
        `Execution engine stopped unexpectedly while run ${input.runId} was ${latest.status}/${latest.phase}`,
      )
    }
    if (nowMs() >= stopAtMs()) {
      try {
        input.storage.command({ requestId: randomUUID(), runId: input.runId, action: 'stop' })
      } catch {
        /* run already terminal */
      }
      const after = input.storage.run(input.runId)
      return { timedOut: true, status: after.status, phase: after.phase }
    }
    if (nowMs() - last > 5_000) {
      last = nowMs()
      input.onTick?.(run.status, run.phase)
    }
    await delay(200)
  }
}

export async function stopEngine(engine: Execution): Promise<number> {
  await engine.stop()
  const deadline = nowMs() + 5_000
  while (nowMs() < deadline) {
    const busy =
      (engine as unknown as { active: Map<string, unknown> }).active.size +
      (engine as unknown as { coordinator: Map<string, unknown> }).coordinator.size +
      (engine as unknown as { threatModeling: Map<string, unknown> }).threatModeling.size +
      (engine as unknown as { runAuthInFlight: Map<string, unknown> }).runAuthInFlight.size
    if (busy === 0) return 0
    await delay(50)
  }
  const left =
    (engine as unknown as { active: Map<string, unknown> }).active.size +
    (engine as unknown as { coordinator: Map<string, unknown> }).coordinator.size +
    (engine as unknown as { threatModeling: Map<string, unknown> }).threatModeling.size +
    (engine as unknown as { runAuthInFlight: Map<string, unknown> }).runAuthInFlight.size
  return left
}

// ---------------------------------------------------------------------------------------------
// --synth: ephemeral loopback Synth-LLM as the cell's only model profile ($0, unmodified Execution)
// ---------------------------------------------------------------------------------------------

export interface SynthBenchTelemetry {
  policy: SynthPolicyId
  seed: number
  requests: number
  sseStreamsCompleted: number
  faultsInjected: number
  coverageBits: number
  /** Wire-level Synth-LLM invariant signature codes (`I<n>:<code>`); empty when green. */
  invariantViolations: string[]
}

/** Run outcome folded into the I3 (terminal status) / I5 (durable transcript) Synth-LLM invariants. */
export interface SynthBenchOutcome {
  runStatus?: string
  turnsUsed?: number
  durableTranscriptTurns?: number
}

export interface SynthBenchSession {
  profileId: string
  /** Register cell persona secrets (live: checked on every later request) so I7 `secret_leak` is never vacuous. */
  trackSecrets(values: readonly string[]): void
  snapshot(outcome?: SynthBenchOutcome): SynthBenchTelemetry
  close(): Promise<void>
}

/**
 * Boot an ephemeral Synth-LLM listener and register it as the cell store's loopback `$0` profile.
 * `KOVO_ALLOW_LOCAL_MODEL=1` is scoped to the session (the cell's run dials the loopback) and restored on `close()`.
 */
export async function startSynthBenchSession(input: {
  storage: Store
  policy: SynthPolicyId
  seed: number
}): Promise<SynthBenchSession> {
  const bits = new Set<string>()
  const secrets: string[] = []
  const server = await createSynthLlmServer()
  const sid = `bench-${input.seed}`
  const priorLocalModel = process.env.KOVO_ALLOW_LOCAL_MODEL
  const restoreEnv = (): void => {
    if (priorLocalModel === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = priorLocalModel
  }
  server.registerSession(sid, {
    policy: coverageProbe(buildSynthPolicy(input.policy, 'same_profile'), bits),
    seed: input.seed,
    secrets,
  })
  try {
    const profileId = await seedLoopbackProfile(
      input.storage,
      server.baseUrlFor(sid),
      `Synth-LLM ${input.policy}`,
    )
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    const snapshot = (outcome: SynthBenchOutcome = {}): SynthBenchTelemetry => {
      const t = server.getTelemetry(sid)
      const report = checkSynthRunInvariants({ policy: input.policy, telemetry: t, ...outcome })
      return {
        policy: input.policy,
        seed: input.seed,
        requests: t.requests,
        sseStreamsCompleted: t.sseStreamsCompleted,
        faultsInjected: t.faultsInjected,
        coverageBits: bits.size,
        invariantViolations: report.violations.map(v => `${v.id}:${v.code}`),
      }
    }
    const trackSecrets = (values: readonly string[]): void => {
      for (const v of values) if (v && !secrets.includes(v)) secrets.push(v)
    }
    return { profileId, trackSecrets, snapshot, close: () => (restoreEnv(), server.close()) }
  } catch (error) {
    restoreEnv()
    await server.close()
    throw error
  }
}

/**
 * Worker-turn totals for the I5 invariant. `durableTranscriptTurns` is 0 when ANY worker that used turns has no durable
 * transcript (a missing worker assignment counts as none), so one transcript-less worker can never hide behind another.
 */
export function synthRunTurnOutcome(
  storage: Store,
  runId: string,
): Pick<SynthBenchOutcome, 'turnsUsed' | 'durableTranscriptTurns'> {
  let turnsUsed = 0,
    durable = 0,
    missing = false
  for (const w of storage.workerList(runId)) {
    if (w.turnsUsed <= 0) continue
    turnsUsed += w.turnsUsed
    let turns = 0
    // No assignment / unreadable session => no durable transcript: surfaced as I5 `no_durable_transcript`, not swallowed.
    try {
      turns = readWorkerSession(storage, runId, w.id).turns.length
    } catch {
      turns = 0
    }
    if (turns === 0) missing = true
    durable += turns
  }
  return { turnsUsed, durableTranscriptTurns: missing ? 0 : durable }
}
