/**
 * Production `V9Option7ExecutionSeam -> KovoScanRuntime` bridge (C38 W3): binds the six host-owned capability ports
 * a `KovoEngine` drives to the SAME live run-session primitives the default swarm uses — never a second copy:
 *
 *   - `broker.send`      -> `seam.v9Transport` (the run's request broker + `graph.originBudgetBreaker` + approval
 *                           grant). Broker refusals surface as a structured `{ ok: false, error }` refusal error
 *                           (`BROKER_DENIED` / `BROKER_CIRCUIT_OPEN` / ...); the bridge owns no breaker of its own.
 *                           Unconfigured personas fail closed (`UNKNOWN_PERSONA`) before any wire write; only the
 *                           shared unauthenticated aliases (`persona-aliases.ts`) canonicalise to `anonymous`.
 *   - `kernel.prove`     -> `seam.swarmRuntime.verifyFinding` (live kernel settlement + run `FindingSink`); prove-route
 *                           names (`ORACLE_ROUTES` canonicals / aliases) resolve to their `verify_finding` oracle id.
 *   - `kernel.runProofScript` -> `CodingProveHost` whose HTTP rides the same broker transport SINGLE-HOP
 *                           (`followRedirects: false`, so a recorded exchange never pairs hop-1's request with a
 *                           followed hop's response) and whose exchanges land in the run fact log; a 2-round
 *                           confirmation only counts once `verifyFinding` re-settles its receipt exchanges into the
 *                           `FindingSink` (fail closed otherwise). Fallback receipt ids are canonical (sorted refs).
 *                           The kernel port (`seam-kernel-port.ts`) carries host custody stamps, live role-denial
 *                           premises and rejected-round leads. `kernel.runExploreScript` rides the same send; only an
 *                           explore hop may opt into `followRedirects` (default `false`), a proof hop never does.
 *   - responses          -> the agent wire view: the transport's raw capture with only Kovo's broker-injected persona
 *                           secrets exact-scrubbed (`projectExactScrubbedWireView`), so target-returned CSRF tokens,
 *                           JWTs, reset tokens and cookies stay readable; persisted surfaces keep heuristic redaction.
 *   - `transcript`       -> `createV9DurableTranscriptWriter(seam.transcript)` (`agent-sessions/<sessionId>.sqlite`);
 *                           every committed assistant turn also reaches `seam.onTurn` (live `turnsUsed`).
 *   - `sandbox`          -> `seam.swarmRuntime.sandboxReplPool` leases (`<assignmentId>-repl-<slot>` sessions),
 *                           `execBash` forwarded to the worker session's `shellExec` (`docker-proxy EXEC=0` safe).
 *   - `coverage`         -> the SAME earned-completion binding `createKovoScanRuntime` uses
 *                           (`runtime-coverage-binding.ts`), fed passively by every broker hop, `kernel.prove` /
 *                           proof-script verdict, `repo.readSlice` and workspace shell read; resumed from the run's
 *                           open mirrored frontier rows and mirrored back onto it at `close()` (`seam-coverage-frontier.ts`).
 *
 * Every per-run map / set / timer is released by `close()` (idempotent).
 */
import { relative } from 'node:path'
import { realpathSync } from 'node:fs'
import { BrokerCircuitOpen, BrokerDenied } from '../../boundary/transport/broker-types.ts'
import type { CoverageSummary } from '../../core/coverage/coverage-summary.ts'
import { wireTemplateIdentity } from '../../core/coverage/obligation-priority.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSandboxExecRequest,
  RuntimeSandboxExecResult,
  RuntimeSandboxPort,
  RuntimeTranscriptPort,
  RuntimeTranscriptTurn,
  RuntimeWireTemplate,
  RuntimeCoverageSummary,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ResponseExchange } from '../../discovery/blackbox/response-frontier-extractor.ts'
import { walkRepoFiles } from '../../discovery/providers/phase0/repo-files.ts'
import type { WorkerSession } from '../../runtime/sandbox/worker-backend.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../../run-safety-budgets.ts'
import type { CodingProvePersonaInfo } from '../../verify/coding-prove/index.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../verify/coding-prove/persona-aliases.ts'
import { bodyTruncatedMark as truncationMark } from '../../verify/coding-prove/prove-response-helpers.ts'
import { readRawCapture, type EngineHttpResponse } from '../engine-contracts.ts'
import { normalizeOriginAllowlist, V9BrokerPolicyRejection } from '../broker-policy.ts'
import { HostQuarantinedError } from '../host-timeout-breaker.ts'
import { resolveV9RunBudget, type V9Option7ExecutionSeam, type V9Option7RunRef } from '../index.ts'
import type { V9EngineHttpRequest } from '../live-egress.ts'
import { projectExactScrubbedWireView } from '../live-wire-body.ts'
import {
  createV9DurableTranscriptWriter,
  type Option7TurnEntry,
  type Option7TurnRecord,
  type V9DurableTranscriptWriter,
} from '../live-transcript-writer.ts'
import { PrincipalScopeDeniedError } from '../proxy-grid.ts'
import {
  createRuntimeCoverageBinding,
  type HostedRuntimeCoveragePort,
  type RuntimeCoverageBinding,
} from '../runtime-coverage-binding.ts'
import type { SandboxReplPool, SandboxReplSessionPort } from '../sandbox-repl.ts'
import { loadJailedSourceLines } from '../source-tools.ts'
import { resolveSwarmGlobalTurnCeiling } from './turn-ceiling.ts'
import { createSeamLlmPort } from './seam-llm-port.ts'
import { readTranscriptToolCalls } from './transcript-tool-calls.ts'
import { SeamBrokerRefusal, type SeamBrokerRefusalCode } from './broker-refusal.ts'
import { mirrorCoverageToFrontier, resumeCoverageFromFrontier } from './seam-coverage-frontier.ts'
import type { SwarmLlmPort } from './worker-loop.ts'
import {
  createSeamKernelPort,
  type SeamKernelPort,
  type SeamProveSend,
} from './seam-kernel-port.ts'

/** Response header carrying the run fact-log exchange id an engine cites back as `kernel.prove` evidence. */
const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
const TITLE_RE = /<title[^>]*>([^<]*)<\/title>/i

export type { SeamBrokerRefusalCode }

/** Persona summary engines read off the runtime (`rt.personas`). */
export interface SeamSwarmPersona {
  readonly id: string
  readonly authenticated: boolean
  /** The broker-enforced origin scope (grant persona, else grid principal); absent = unscoped. */
  readonly originAllowlist?: readonly string[]
}

export interface SeamCodingSwarmRuntime extends KovoScanRuntime {
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly SeamSwarmPersona[]
  readonly transcript: RuntimeTranscriptPort
  /** The run's live turn driver as the swarm LLM port (absent: the engine runs its deterministic floor only). */
  readonly llm?: SwarmLlmPort
  readonly kernel: SeamKernelPort
  /** The run's earned-completion ledger + completion barrier (parity with `createKovoScanRuntime`). */
  readonly coverage: HostedRuntimeCoveragePort
  getCoverageSummary(): CoverageSummary
  readonly repo:
    | (NonNullable<KovoScanRuntime['repo']> & {
        listFiles(prefix?: string): Promise<readonly string[]>
      })
    | null
}

/** Measured bridge state projected into the run's completion contract (never estimated). */
export interface SeamBridgeSnapshot {
  readonly turnsExecuted: number
  readonly durableTranscriptTurns: number
  readonly originsVisited: readonly string[]
  readonly originsQuarantined: readonly string[]
  readonly originsUncovered: readonly string[]
  readonly brokerRefusals: Readonly<Record<string, number>>
  readonly counters: Readonly<Record<string, number>>
  /** Ledger outcome counts at snapshot time (the full summary rides the durable frontier into the run report). */
  readonly coverage: Pick<RuntimeCoverageSummary, 'obligations' | 'byOutcome' | 'yieldDecision'>
}

export interface SeamRuntimeBridge {
  readonly runtime: SeamCodingSwarmRuntime
  readonly config: KovoEngineConfig
  snapshot(): SeamBridgeSnapshot
  /** Commit pending turns, close the durable transcript, abort sandbox turns, release per-run state (idempotent). */
  close(): Promise<SeamBridgeSnapshot>
}

type ShellCapableSession = SandboxReplSessionPort & Required<Pick<WorkerSession, 'shellExec'>>

interface BridgeState {
  readonly runId: string
  readonly seam: V9Option7ExecutionSeam
  readonly counters: Map<string, number>
  readonly refusals: Map<string, number>
  readonly visited: Set<string>
  bump(name: string, delta?: number): void
}

const positive = (v: number | undefined): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : undefined

function normalizedOrigin(raw: string): string | null {
  return URL.canParse(raw) ? new URL(raw).origin.toLowerCase() : null
}

/** Approved in-scope origins: the seam's approved set, else the routes' origins (fail fast when none). */
function resolveAllowedOrigins(seam: V9Option7ExecutionSeam, runId: string): string[] {
  const raw =
    seam.allowedOrigins && seam.allowedOrigins.length > 0
      ? seam.allowedOrigins
      : (seam.routes ?? []).map(r => r.origin)
  const out = [...new Set(raw.map(normalizedOrigin).filter((o): o is string => o !== null))]
  if (out.length === 0)
    throw new Error(`coding-swarm seam bridge: run ${runId} has no approved in-scope origin.`)
  return out
}

/** Credentialed personas = the run grant's personas (the broker's credential authority) + seam principals. */
function resolvePersonas(seam: V9Option7ExecutionSeam): {
  summaries: SeamSwarmPersona[]
  prove: CodingProvePersonaInfo[]
} {
  // The grid's synthetic unauthenticated principal (`privilegeTier: 'anon'`, or any unauthenticated alias id) is the
  // `anonymous` persona, never a credentialed one: kept as such, it was an "authenticated" actor outside the grant
  // whose differentials cite only unapproved terminals (`terminal_actor_unapproved`).
  const principals = new Map(
    (seam.principals ?? []).filter(p => p.privilegeTier !== 'anon').map(p => [p.id, p]),
  )
  const grantPersonas = seam.swarmRuntime?.personas
  const ids = new Set<string>([...(grantPersonas?.keys() ?? []), ...principals.keys()])
  for (const id of ids) if (canonicalPersonaId(id) === ANONYMOUS_PERSONA) ids.delete(id)
  const sorted = [...ids].sort()
  const prove = sorted.map(id => {
    const p = principals.get(id)
    const tenant = p && p.tenantId !== 'unresolved' ? p.tenantId : null
    return { id, tenant, role: p?.role ?? null, authenticated: true }
  })
  const summaries = [
    { id: ANONYMOUS_PERSONA, authenticated: false },
    ...sorted.map((id): SeamSwarmPersona => {
      const raw = grantPersonas?.get(id)?.originAllowlist ?? principals.get(id)?.originAllowlist
      const originAllowlist = normalizeOriginAllowlist(raw)
      return { id, authenticated: true, ...(originAllowlist ? { originAllowlist } : {}) }
    }),
  ]
  return { summaries, prove }
}

function classifyRefusal(err: unknown, origin: string): SeamBrokerRefusal | null {
  if (err instanceof BrokerCircuitOpen)
    return new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', origin, err.reason, err)
  if (err instanceof HostQuarantinedError)
    return new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', origin, err.reason, err)
  if (err instanceof BrokerDenied)
    return new SeamBrokerRefusal('BROKER_DENIED', origin, err.reasonCode ?? null, err)
  // Pre-broker admission (zero wire bytes): a persona outside its origin scope is a principal-scope refusal; a
  // caller-set broker-owned header is a broker denial. Enforcement is unchanged — only the throw is structured.
  if (err instanceof V9BrokerPolicyRejection) {
    const code =
      err.reason === 'origin_not_in_persona_allowlist' ? 'PRINCIPAL_SCOPE_DENIED' : 'BROKER_DENIED'
    return new SeamBrokerRefusal(code, origin, err.reason, err)
  }
  if (err instanceof PrincipalScopeDeniedError) {
    return new SeamBrokerRefusal('PRINCIPAL_SCOPE_DENIED', origin, err.principalId, err)
  }
  return null
}

/**
 * The engine-facing response: projected from the transport's pre-heuristic raw capture through the shared exact-value
 * scrub of the capture's persona secrets. A response without a capture keeps the transport's redacted view (counted).
 */
function toRuntimeResponse(st: BridgeState, res: EngineHttpResponse): RuntimeHttpResponse {
  const hasRaw = readRawCapture(res) !== null
  st.bump(hasRaw ? 'seam.raw_exact_scrub_projected' : 'seam.raw_capture_absent')
  const view = projectExactScrubbedWireView(res)
  return {
    status: view.status,
    headers: { ...view.headers, ...truncationMark(view), [EXCHANGE_ID_HEADER]: view.exchangeId },
    body: view.bodyText ?? '',
  }
}

type SeamSend = (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>

/**
 * Fail closed on unconfigured personas (BH27 parity with the hosted adapter): a configured run persona passes as-is,
 * an explicit unauthenticated alias canonicalises to `anonymous`, anything else is refused BEFORE the broker so an
 * invented id is never sent uncredentialed while recorded as an authenticated actor.
 */
function resolveSendPersona(
  personaIds: ReadonlySet<string>,
  requested: string,
  origin: string,
  refuse: (refusal: SeamBrokerRefusal) => never,
): string {
  if (personaIds.has(requested)) return requested
  const canonical = canonicalPersonaId(requested)
  if (canonical === ANONYMOUS_PERSONA) return canonical
  const valid = [...personaIds, ANONYMOUS_PERSONA].sort().join(', ')
  return refuse(
    new SeamBrokerRefusal(
      'UNKNOWN_PERSONA',
      origin,
      requested,
      undefined,
      `valid personas: ${valid}`,
    ),
  )
}

/** `broker.send` over the run's ONE broker transport (approval grant, `prod_readonly`, origin budget breaker). */
function createSeamSend(
  st: BridgeState,
  personaIds: ReadonlySet<string>,
  observe: (exchange: ResponseExchange) => void,
): { send: SeamSend; proveSend: SeamProveSend } {
  const transport = st.seam.v9Transport!
  const refuse = (refusal: SeamBrokerRefusal): never => {
    st.refusals.set(refusal.error, (st.refusals.get(refusal.error) ?? 0) + 1)
    st.bump(`broker.refused.${refusal.error}`)
    throw refusal
  }
  const dispatch = async (
    requested: string,
    req: RuntimeHttpRequest,
    proveHop: boolean,
    signal?: AbortSignal,
    custody?: ProveExchangeStamper,
  ): Promise<RuntimeHttpResponse> => {
    const url = new URL(req.url)
    if (req.skipOrigin) refuse(new SeamBrokerRefusal('SKIP_ORIGIN_UNSUPPORTED', url.origin, null))
    // Prove-host hops are single-hop unless an explore hop opts in; a custody-stamped (proof) exchange never follows.
    const follow = proveHop && req.followRedirects === true
    if (follow && custody) {
      throw new TypeError(
        'coding-swarm seam bridge: a custody-stamped proof exchange is single-hop.',
      )
    }
    if (follow) st.bump('broker.explore_follow_redirects')
    const persona = resolveSendPersona(personaIds, requested, url.origin, refuse)
    const anonymous = persona === ANONYMOUS_PERSONA
    // A timed-out prove round never starts a new wire write; an in-flight one settles and is drained by the host.
    signal?.throwIfAborted()
    st.bump('broker.exchanges')
    const wire: V9EngineHttpRequest = {
      origin: url.origin,
      method: req.method.toUpperCase(),
      path: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
      // In-memory bytes ride the broker byte staging verbatim; `live-egress` rejects conflicting body shapes.
      ...(req.multipartParts !== undefined ? { multipartParts: req.multipartParts } : {}),
      ...(req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : {}),
      ...(req.session !== undefined ? { session: req.session } : {}),
      ...(anonymous ? {} : { principalId: persona }),
      ...(proveHop ? { followRedirects: follow } : {}),
      ...(custody ? { hostCustody: custody } : {}),
    }
    let res: EngineHttpResponse
    try {
      res = await transport(wire)
    } catch (err) {
      const refusal = classifyRefusal(err, url.origin)
      if (refusal) refuse(refusal)
      throw err
    }
    st.visited.add(url.origin.toLowerCase())
    const { status, headers = {}, bodyText = '' } = res
    observe({ url: url.href, method: wire.method, status, headers, body: bodyText })
    return toRuntimeResponse(st, res)
  }
  return {
    send: (persona, req) => dispatch(persona, req, false),
    // The broker carries `multipartParts` / `bodyBase64` as raw bytes (the prove host's byte-body capability).
    proveSend: Object.assign(
      (
        persona: string,
        req: RuntimeHttpRequest,
        signal: AbortSignal,
        custody?: ProveExchangeStamper,
      ) => dispatch(persona, req, true, signal, custody),
      { byteBodies: true as const },
    ),
  }
}

const stringField = (
  meta: Readonly<Record<string, unknown>> | undefined,
  key: string,
): string | undefined => {
  const v = meta?.[key]
  return typeof v === 'string' && v.trim().length > 0 ? v : undefined
}

/** One tool-result turn -> its durable entry; `args` = the originating assistant call's parsed arguments. */
function toolEntry(
  turn: RuntimeTranscriptTurn,
  callArgs: ReadonlyMap<string, Record<string, unknown>> | undefined,
): Option7TurnEntry {
  const callId = stringField(turn.metadata, 'toolCallId')
  const args = callId !== undefined ? callArgs?.get(callId) : undefined
  return {
    callId: callId ?? `${turn.sessionId}:${turn.turnIndex}`,
    tool: turn.toolName ?? 'tool',
    arguments: args ? { ...args } : {},
    result: turn.content,
    ...(turn.metadata?.['isError'] === true ? { isError: true } : {}),
  }
}

interface SeamTranscriptBinding {
  readonly port: RuntimeTranscriptPort
  turnsExecuted(): number
  turnsWritten(): number
  close(): Promise<void>
}

/**
 * Engine transcript turns -> durable v9 turn records. An assistant turn opens one record per engine session; the tool
 * results that follow attach to it; the next turn of that session (or `flush`) commits it to the durable writer AND
 * `seam.onTurn`, so `turnsUsed` never runs ahead of the durable rows. System / user prompts are not investigator turns.
 * A record's `turnsExecuted` is its COMMIT sequence, not its open order: concurrent sessions (and each worker's final
 * text-only turn, which stays open until `flush`) commit out of open order, and the durable rows + `onTurn` stream
 * must stay strictly increasing (1, 2, ...) in the order they are emitted.
 */
function createSeamTranscript(
  st: BridgeState,
  writer: V9DurableTranscriptWriter,
): SeamTranscriptBinding {
  const open = new Map<string, Option7TurnRecord>()
  /** Per open assistant turn: its tool calls' parsed arguments by call id (released on commit). */
  const openCalls = new Map<string, Map<string, Record<string, unknown>>>()
  /** Assistant turns executed (opened). */
  let turnsExecuted = 0
  /** Assistant turns committed to the writer + `onTurn` (the emitted `turnsExecuted` sequence). */
  let turnsCommitted = 0
  let closed = false
  const commit = (sessionId: string): void => {
    const record = open.get(sessionId)
    if (!record) return
    open.delete(sessionId)
    openCalls.delete(sessionId)
    record.turnsExecuted = ++turnsCommitted
    if (!record.text && !record.thinking && record.entries.length === 0)
      record.text = '(no assistant text)'
    writer.recordTurn(record)
    st.seam.onTurn?.(record)
  }
  const recordTurn = (turn: RuntimeTranscriptTurn): void => {
    if (closed) return void st.bump('transcript.turn_after_close')
    const assetId = stringField(turn.metadata, 'area') ?? turn.sessionId
    if (turn.role === 'tool') {
      const pending = open.get(turn.sessionId)
      if (pending) {
        const entry = toolEntry(turn, openCalls.get(turn.sessionId))
        if (Object.keys(entry.arguments).length === 0)
          st.bump('transcript.tool_result_without_call_args')
        return void pending.entries.push(entry)
      }
      st.bump('transcript.orphan_tool_result')
      writer.recordTurn({
        assetId,
        branchId: turn.sessionId,
        turn: turn.turnIndex,
        turnsExecuted: turnsCommitted,
        entries: [toolEntry(turn, undefined)],
      })
      return
    }
    commit(turn.sessionId)
    if (turn.role !== 'assistant') return
    turnsExecuted += 1
    const cached = turn.metadata?.['cachedInputTokens']
    if (typeof cached === 'number' && Number.isFinite(cached) && cached > 0)
      st.bump('llm.cached_input_tokens', cached)
    const thinking =
      stringField(turn.metadata, 'thinking') ?? stringField(turn.metadata, 'reasoning')
    openCalls.set(turn.sessionId, readTranscriptToolCalls(turn.metadata))
    open.set(turn.sessionId, {
      assetId,
      branchId: turn.sessionId,
      turn: turn.turnIndex,
      turnsExecuted: 0, // assigned on commit
      ...(turn.content.trim() ? { text: turn.content } : {}),
      ...(thinking ? { thinking } : {}),
      entries: [],
    })
  }
  const flush = async (): Promise<void> => {
    for (const sessionId of [...open.keys()]) commit(sessionId)
    await writer.flush()
  }
  return {
    port: { recordTurn, flush },
    turnsExecuted: () => turnsExecuted,
    turnsWritten: () => writer.turnsWritten(),
    close: async () => {
      if (closed) return
      await flush()
      closed = true
      open.clear()
      openCalls.clear()
      await writer.close()
    },
  }
}

function hasShellExec(session: SandboxReplSessionPort): session is ShellCapableSession {
  return typeof (session as { shellExec?: unknown }).shellExec === 'function'
}

/** `sandbox.execBash` over the run's REPL pool: one lease per call, forwarded to the session's `shell_exec`. */
function createSeamSandbox(
  st: BridgeState,
  pool: SandboxReplPool,
): { port: RuntimeSandboxPort; dispose(): void } {
  const controller = new AbortController()
  const onRunAbort = (): void => controller.abort(new Error('Run aborted.'))
  st.seam.signal?.addEventListener('abort', onRunAbort, { once: true })
  const port: RuntimeSandboxPort = {
    async execBash(req: RuntimeSandboxExecRequest): Promise<RuntimeSandboxExecResult> {
      if (controller.signal.aborted) throw new Error('coding-swarm seam sandbox is closed.')
      st.bump('sandbox.shell_exec.calls')
      const lease = await pool.acquire(controller.signal)
      let broken = false
      try {
        if (!hasShellExec(lease.session)) {
          throw new Error(
            'coding-swarm seam sandbox: REPL session does not expose shell_exec (worker backend required).',
          )
        }
        const res = await lease.session.shellExec(
          {
            command: req.command,
            ...(req.cwd !== undefined ? { cwd: req.cwd } : {}),
            ...(req.env !== undefined ? { env: { ...req.env } } : {}),
            ...(req.timeoutMs !== undefined ? { timeoutMs: req.timeoutMs } : {}),
          },
          controller.signal,
        )
        if (res.truncated) st.bump('sandbox.shell_exec.spilled')
        if (res.spillTruncated) st.bump('sandbox.shell_exec.spill_truncated')
        return res
      } catch (err) {
        broken = hasShellExec(lease.session)
        throw err
      } finally {
        await lease.release(broken)
      }
    },
  }
  return {
    port,
    dispose: () => {
      st.seam.signal?.removeEventListener('abort', onRunAbort)
      controller.abort(new Error('coding-swarm seam sandbox closed.'))
    },
  }
}

function createSeamRepoPort(
  repoDir: string | null | undefined,
  onRead: (relPath: string) => void,
): SeamCodingSwarmRuntime['repo'] {
  const rootDir = typeof repoDir === 'string' && repoDir.trim().length > 0 ? repoDir.trim() : null
  if (!rootDir) return null
  return {
    rootDir,
    async readSlice(relPath, startLine, endLine) {
      if (
        !Number.isInteger(startLine) ||
        !Number.isInteger(endLine) ||
        startLine < 1 ||
        endLine < startLine
      ) {
        throw new RangeError(
          `repo.readSlice needs 1-based start <= end (got ${startLine}..${endLine})`,
        )
      }
      const loaded = loadJailedSourceLines(rootDir, relPath)
      if (!loaded.ok) throw new Error(`${loaded.errorCode}: ${loaded.message}`)
      onRead(relPath)
      return loaded.lines.slice(startLine - 1, endLine).join('\n')
    },
    async listFiles(prefix) {
      const root = realpathSync(rootDir)
      const rel = walkRepoFiles(root).map(abs => relative(root, abs).split('\\').join('/'))
      return (prefix ? rel.filter(p => p.startsWith(prefix)) : rel).sort()
    },
  }
}

/** Broker-observed wire templates (catalog first, then stored routes), de-duplicated by `wireTemplateIdentity`. */
function createSeamVaultPort(
  st: BridgeState,
  allowedOrigins: readonly string[],
): KovoScanRuntime['vault'] {
  return {
    listTemplates(limit) {
      const catalog = st.seam.wireCatalog
      const fromCatalog = catalog ? catalog.topTemplates(catalog.size, allowedOrigins) : []
      const seen = new Set<string>()
      const out: RuntimeWireTemplate[] = []
      const add = (t: RuntimeWireTemplate): void => {
        const key = wireTemplateIdentity(t)
        if (!seen.has(key)) out.push(t)
        seen.add(key)
      }
      for (const t of fromCatalog) {
        add({
          method: t.method,
          pathTemplate: t.pathTemplate,
          ...(t.operationKey ? { opId: t.operationKey } : {}),
        })
      }
      for (const r of st.seam.routes ?? []) add({ method: r.method, pathTemplate: r.pathTemplate })
      return limit !== undefined && limit >= 0 ? out.slice(0, limit) : out
    },
    roleDenialCount() {
      // The run's live role-denial ledger (hosted-adapter parity); a seam without one reports it, never guesses.
      const ledger = st.seam.swarmRuntime?.liveRoleDenialLedger
      if (ledger) return ledger.pairsRecorded
      st.bump('vault.role_denial_ledger_unbound')
      return 0
    },
  }
}

function createSeamBrowserPort(st: BridgeState, send: SeamSend): KovoScanRuntime['browser'] {
  return {
    async navigate(persona, url) {
      st.bump('browser.http_navigate')
      const res = await send(persona, { method: 'GET', url })
      const title = TITLE_RE.exec(res.body)?.[1]?.trim()
      return { status: res.status, ...(title ? { title } : {}) }
    },
  }
}

function openSeamTranscriptWriter(
  seam: V9Option7ExecutionSeam,
  runId: string,
): V9DurableTranscriptWriter {
  const t = seam.transcript
  if (!t || !t.directory || !t.sessionId) {
    throw new Error(
      `coding-swarm seam bridge: run ${runId} has no durable transcript binding (seam.transcript).`,
    )
  }
  return createV9DurableTranscriptWriter({
    directory: t.directory,
    sessionId: t.sessionId,
    ...(t.secrets ? { secrets: t.secrets } : {}),
    onError: message =>
      seam.storage.event(
        runId,
        'v9.option7.transcript_error',
        `Durable transcript degraded: ${message}`,
        {
          sessionId: t.sessionId,
        },
      ),
  })
}

function resolveEngineConfig(
  seam: V9Option7ExecutionSeam,
  runId: string,
  target: string,
): KovoEngineConfig {
  const stored = seam.storage.run(runId)
  // No operator budget configured => the engine is bounded by the run deadline / broker run-limit checks only.
  const budgetUsd =
    positive(seam.budgetUsd) ?? positive(stored.budgetUsd) ?? Number.POSITIVE_INFINITY
  // The ONE swarm-wide turn ceiling (same resolver as the v9 turn driver), sized from the run's wall-clock window.
  const nowMs = Date.now()
  const { deadlineMs, runStartedAtMs } = resolveV9RunBudget(seam, runId, nowMs)
  const { maxTurns } = resolveSwarmGlobalTurnCeiling({
    ...(deadlineMs !== undefined && runStartedAtMs !== undefined
      ? { maxDurationMs: deadlineMs - runStartedAtMs }
      : {}),
    deadlineMs: deadlineMs ?? nowMs,
    nowMs,
    ...(Number.isFinite(budgetUsd) ? { budgetUsd } : {}),
  })
  return { target, budgetUsd, maxTurns }
}

/** Fail fast on a seam that cannot back the production ports (no silent `deterministic-no-llm`-style fallback). */
function assertSeamCapabilities(seam: V9Option7ExecutionSeam, runId: string): void {
  const missing = [
    seam.v9Transport ? null : 'v9Transport',
    seam.swarmRuntime?.verifyFinding ? null : 'swarmRuntime.verifyFinding',
    seam.swarmRuntime?.factLog ? null : 'swarmRuntime.factLog',
  ].filter((m): m is string => m !== null)
  if (missing.length > 0) {
    throw new Error(`coding-swarm seam bridge: run ${runId} seam lacks ${missing.join(', ')}.`)
  }
}

/**
 * The run's coverage binding (white-box when the seam resolved a repo). A resumed run (`--resume-run`, or a
 * `budget_paused` run re-opened) re-owes the OPEN obligations its durable frontier carries; a seam without a frontier
 * store tracks coverage in memory only and says so (`coverage.frontier_unbound`).
 */
function bindSeamCoverage(
  st: BridgeState,
  origin: string,
  personas: readonly SeamSwarmPersona[],
): RuntimeCoverageBinding {
  const { seam } = st
  const coverage = createRuntimeCoverageBinding({
    origin,
    personas,
    whiteBox: typeof seam.v9RepoDir === 'string' && seam.v9RepoDir.trim().length > 0,
    factLog: seam.swarmRuntime!.factLog!,
    bump: st.bump,
  })
  if (!seam.frontierStore) {
    st.bump('coverage.frontier_unbound')
    return coverage
  }
  const { resumed, rejected } = resumeCoverageFromFrontier(seam.frontierStore, coverage.port)
  if (resumed > 0) st.bump('coverage.frontier_resumed', resumed)
  if (rejected > 0) st.bump('coverage.frontier_resume_rejected', rejected)
  return coverage
}

/** Close-time hand-off: every ledger obligation onto the run's durable frontier, BEFORE `closeRunSession` reads it. */
function mirrorSeamCoverage(st: BridgeState, coverage: RuntimeCoverageBinding): void {
  if (!st.seam.frontierStore) return
  try {
    const obligations = coverage.port.exportSnapshot().obligations
    st.bump(
      'coverage.frontier_mirrored',
      mirrorCoverageToFrontier(st.seam.frontierStore, obligations),
    )
  } catch (err) {
    // Surfaced, never silent: the report then summarizes the frontier without this run's ledger rows.
    st.bump('coverage.frontier_mirror_failed')
    st.seam.storage.event(
      st.runId,
      'v9.option7.coverage_mirror_failed',
      `Coverage ledger could not be persisted: ${seamFailureMessage(err)}`,
      { errorName: err instanceof Error ? err.name : typeof err },
    )
  }
}

/** Build the production `KovoScanRuntime` (+ engine config) for one run over its live execution seam. */
export function buildCodingSwarmRuntimeFromSeam(
  seam: V9Option7ExecutionSeam,
  run: V9Option7RunRef,
): SeamRuntimeBridge {
  assertSeamCapabilities(seam, run.id)
  const allowedOrigins = resolveAllowedOrigins(seam, run.id)
  const config = resolveEngineConfig(seam, run.id, allowedOrigins[0]!)
  const counters = new Map<string, number>()
  const st: BridgeState = {
    runId: run.id,
    seam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  const personas = resolvePersonas(seam)
  const transcript = createSeamTranscript(st, openSeamTranscriptWriter(seam, run.id))
  const coverage = bindSeamCoverage(st, allowedOrigins[0]!, personas.summaries)
  const personaIds = new Set(personas.prove.map(p => p.id))
  const { send, proveSend } = createSeamSend(st, personaIds, coverage.observeExchange)
  const pool = seam.swarmRuntime?.sandboxReplPool ?? null
  const sandbox = pool ? createSeamSandbox(st, pool) : null
  const observed = coverage.observeSandbox(sandbox ? { sandbox: sandbox.port } : {})
  const factLog = seam.swarmRuntime!.factLog!
  const startedAtMs = Date.now()
  const runtime: SeamCodingSwarmRuntime = {
    runId: run.id,
    allowedOrigins,
    personas: personas.summaries,
    broker: { send, factLogCount: () => factLog.size },
    kernel: coverage.observeKernel(
      createSeamKernelPort(
        st,
        proveSend,
        allowedOrigins,
        personas.prove,
        coverage.observeProofScript,
      ),
    ),
    coverage: coverage.port,
    getCoverageSummary: () => coverage.port.getSummary(),
    vault: createSeamVaultPort(st, allowedOrigins),
    browser: createSeamBrowserPort(st, send),
    surface: { read: () => null },
    surfaceDir: null,
    repo: createSeamRepoPort(seam.v9RepoDir, coverage.observeSourceRead),
    ...observed,
    ...(seam.v9Llm ? { llm: createSeamLlmPort(seam.v9Llm, allowedOrigins) } : {}),
    transcript: transcript.port,
    telemetry: {
      recordCounter: (name, delta = 1) => st.bump(name, delta),
      spendUsd: () =>
        Math.max(seam.getMetrics?.().costUsd ?? 0, seam.storage.run(run.id).spentUsd ?? 0),
      elapsedSec: () => (seam.getMetrics?.().elapsedMs ?? Date.now() - startedAtMs) / 1000,
    },
  }
  const snapshot = (): SeamBridgeSnapshot => {
    const visited = [...st.visited].sort()
    const breaker = seam.swarmRuntime?.hostBreaker ?? null
    const { obligations, byOutcome, yieldDecision } = coverage.port.getSummary()
    return {
      turnsExecuted: transcript.turnsExecuted(),
      durableTranscriptTurns: transcript.turnsWritten(),
      originsVisited: visited,
      originsQuarantined: breaker ? allowedOrigins.filter(o => breaker.check(o).quarantined) : [],
      originsUncovered: allowedOrigins.filter(o => !st.visited.has(o)),
      brokerRefusals: Object.fromEntries(st.refusals),
      counters: Object.fromEntries([...counters].sort(([a], [b]) => a.localeCompare(b))),
      coverage: { obligations, byOutcome, yieldDecision },
    }
  }
  let closing: Promise<SeamBridgeSnapshot> | null = null
  const close = (): Promise<SeamBridgeSnapshot> =>
    (closing ??= (async () => {
      sandbox?.dispose()
      await transcript.close()
      mirrorSeamCoverage(st, coverage)
      const final = snapshot()
      coverage.dispose()
      counters.clear()
      st.refusals.clear()
      st.visited.clear()
      return final
    })())
  return { runtime, config, snapshot, close }
}

/** Secret-free, bounded failure message for run events (registered `TURN_ERROR_REASON_MAX_CHARS`). */
export function seamFailureMessage(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, TURN_ERROR_REASON_MAX_CHARS)
}
