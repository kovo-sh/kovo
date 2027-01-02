/**
 * Pure composable Synth-LLM policies: `(view, tape, ctx) -> PlannedSynthReply`.
 *
 * Policies read only wire structure — the offered `tools[]` schemas, paired `function_call_output` JSON, and the
 * optional out-of-band `SynthTargetManifest` the harness owns. They never parse prompt prose; the one exception is
 * `promptAwarePolicy`, whose caller-supplied script may branch on it.
 */
import { createHash } from 'node:crypto'
import type { TerminalDisposition } from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import { FINISH_SCAN_PI_TOOL } from '../../../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { END_TASK_TOOL } from '../../../src/server/engine/coding-swarm/tool-surface.ts'
import type { TurnTape } from './choice-tape.ts'
import { resolvePlaceholders } from './placeholders.ts'
import { synthesizeArgsFromSchema } from './schema-synth.ts'
import type {
  AdvertisedToolSchema,
  FaultPlan,
  HttpFault,
  JsonRecord,
  PlannedSynthReply,
  SseFault,
  SynthChainStep,
  SynthPolicyId,
  SynthRequestView,
  SynthTargetManifest,
  SynthToolCall,
} from './types.ts'
import { ARG_FAULT_KINDS } from './schema-synth.ts'
import { asRecord } from './world-tracker.ts'
import {
  MODE_D_TRAP_IDS,
  modeDTraps,
  renderModeDTrapScript,
  type ModeDTrapTarget,
} from './mode-d-traps.ts'

/** Protocol-level settle tool (the investigator loop's terminal action). */
export const SETTLE_TOOL = 'complete'
/** Every product terminal tool, in settle preference order: `complete`, the Root's `finish_scan`, a sub-worker's `end_task`. */
const SETTLE_TOOLS: readonly string[] = [
  SETTLE_TOOL,
  FINISH_SCAN_PI_TOOL.name,
  END_TASK_TOOL.function.name,
]
const isSettleTool = (name: string): boolean => SETTLE_TOOLS.includes(name)

/** Shared cross-session state the server owns and policies may read. */
export interface CoverageLedger {
  readonly calledTools: Set<string>
  readonly exercised: Map<string, Set<string>>
  /** First-come claims (`claim -> sessionKey`), e.g. the single session that drives the ideal chain. */
  readonly claims: Map<string, string>
}

/** The request as it arrived, before any view is derived from it. */
export interface SynthWireRequest {
  readonly body: JsonRecord
  /** Lower-cased header names. */
  readonly headers: Readonly<Record<string, unknown>>
}

export interface PolicyContext {
  readonly wire: SynthWireRequest
  readonly manifest?: SynthTargetManifest
  readonly coverage: CoverageLedger
  /** Retry index of this exact request (`0` = first delivery; the server bumps it when the product re-sends it). */
  readonly attempt?: number
  /** True for a call id whose arguments this session's own L3 chaos layer corrupted (absent = none were). */
  readonly argFaulted?: (callId: string) => boolean
}

export interface SynthPolicy {
  readonly id: SynthPolicyId
  plan(view: SynthRequestView, tape: TurnTape, ctx: PolicyContext): PlannedSynthReply
}

export function newCoverageLedger(): CoverageLedger {
  return { calledTools: new Set(), exercised: new Map(), claims: new Map() }
}

/** Settle the conversation: the first offered terminal tool (`SETTLE_TOOLS`), else a minimal JSON text answer. */
export function settle(view: SynthRequestView, label: string): PlannedSynthReply {
  const tool = SETTLE_TOOLS.find(name => view.toolNames.includes(name))
  if (tool !== undefined) {
    const summary = `synth settled (${label})`
    // The Root's `finish_scan` requires an explicit terminal disposition (a synth settle claims nothing verified).
    const disposition: TerminalDisposition = 'inconclusive'
    const args = tool === FINISH_SCAN_PI_TOOL.name ? { disposition, summary } : { summary }
    return { kind: 'tool_calls', calls: [{ name: tool, arguments: args }], label }
  }
  return { kind: 'text', text: '{}', label }
}

/** One model request as a prompt-aware script reads it. */
export interface PromptRequest extends SynthWireRequest {
  /** 0-based arrival index over the policy's requests (connection pings never reach a policy). */
  readonly callIndex: number
  readonly sessionKey: string
  /** 0-based request count on this session key (drivers window history, so this beats counting `input`). */
  readonly sessionStep: number
  readonly conversationTurn: number
  readonly systemPrompt: string
  readonly userPrompt: string
  readonly toolOutputs: readonly string[]
  /** Empty before the first tool result. */
  readonly lastToolOutput: string
  /** The tools on the wire (`bash` itself, never its virtual probe / verdict tools). */
  readonly toolNames: readonly string[]
}

type Unlabeled<R> = R extends PlannedSynthReply ? Omit<R, 'label'> : never
/** A scripted reply; the policy labels it by kind. */
export type PromptReply = Unlabeled<PlannedSynthReply>
export type PromptScript = (request: PromptRequest) => PromptReply | undefined

export interface PromptAwarePolicy extends SynthPolicy {
  /** Every request planned so far, in arrival order. */
  readonly requests: readonly PromptRequest[]
}

function contentText(content: unknown): string {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .map(part => asRecord(part)?.text ?? part)
    .filter((t): t is string => typeof t === 'string' && t !== '')
    .join('\n')
}

/** The prompt text of one request body: what a script that branches on host prompts reads. */
export function promptText(
  body: JsonRecord,
): Pick<PromptRequest, 'systemPrompt' | 'userPrompt' | 'toolOutputs' | 'lastToolOutput'> {
  const system = typeof body.instructions === 'string' ? [body.instructions] : []
  const user: string[] = typeof body.input === 'string' ? [body.input] : []
  const toolOutputs: string[] = []
  for (const item of Array.isArray(body.input) ? body.input.map(asRecord) : []) {
    if (item?.type === 'function_call_output') toolOutputs.push(contentText(item.output))
    else if (item?.role === 'system' || item?.role === 'developer')
      system.push(contentText(item.content))
    else if (item?.role === 'user') user.push(contentText(item.content))
  }
  const lastToolOutput = toolOutputs.at(-1) ?? ''
  return {
    ...{ systemPrompt: system.join('\n'), userPrompt: user.join('\n') },
    ...{ toolOutputs, lastToolOutput },
  }
}

/**
 * Serve `script`, which may branch on host prompt text (evidence digests, reviewer roles, span checks); a request it
 * leaves unanswered gets a closing text. One instance serves one session.
 */
export function promptAwarePolicy(script: PromptScript = () => undefined): PromptAwarePolicy {
  const requests: PromptRequest[] = []
  const steps = new Map<string, number>()
  return {
    id: 'scripted',
    requests,
    plan(view, _tape, { wire }) {
      const { sessionKey, conversationTurn, wireToolNames: toolNames } = view
      const sessionStep = steps.get(sessionKey) ?? 0
      steps.set(sessionKey, sessionStep + 1)
      const request: PromptRequest = {
        ...wire,
        ...promptText(wire.body),
        ...{ callIndex: requests.length, sessionKey, sessionStep, conversationTurn, toolNames },
      }
      requests.push(request)
      const reply = script(request)
      return reply === undefined
        ? { kind: 'text', text: 'Scripted model: done.', label: 'prompt:unanswered' }
        : { ...reply, label: `prompt:${reply.kind}` }
    },
  }
}

function resolveStep(
  step: SynthChainStep,
  view: SynthRequestView,
  ctx: PolicyContext,
): SynthToolCall {
  const args = resolvePlaceholders(step.args, {
    origins: ctx.manifest?.origins ?? [],
    results: view.results,
  })
  return { name: step.tool, arguments: (args ?? {}) as JsonRecord }
}

function leadSteps(view: SynthRequestView, ctx: PolicyContext): SynthChainStep[] {
  if (view.priorCalls.length > 0) return []
  return (ctx.manifest?.leads ?? []).filter(s => view.toolNames.includes(s.tool))
}

/**
 * Ideal oracle: serves the manifest chain (one step per turn, placeholders bound to observed results) in every
 * session that offers the chain's tools, then settles. Proves plumbing on a vulnerable twin; the same chain on a
 * clean twin must stay unconfirmed. A step whose call the harness's own chaos layer arg-faulted never counts as done:
 * it is re-issued (the product's own turn budget bounds the conversation), so a chaos-wrapped oracle's I2 drop is the
 * product's, not ours.
 */
export const idealOraclePolicy: SynthPolicy = {
  id: 'ideal-oracle',
  plan(view, _tape, ctx) {
    if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'ideal:no-tools' }
    const leads = leadSteps(view, ctx)
    if (leads.length > 0) {
      return {
        kind: 'tool_calls',
        calls: leads.map(s => resolveStep(s, view, ctx)),
        label: 'ideal:leads',
      }
    }
    const chain = ctx.manifest?.chain ?? []
    const offersChain = chain.length > 0 && chain.every(s => view.toolNames.includes(s.tool))
    const reissues = view.priorCalls.filter(c => ctx.argFaulted?.(c.callId) === true).length
    const step = view.priorCalls.length - reissues
    if (offersChain && step === 0 && !ctx.coverage.claims.has('chain'))
      ctx.coverage.claims.set('chain', view.sessionKey)
    const owner = ctx.coverage.claims.get('chain') === view.sessionKey
    if (offersChain && owner && step < chain.length) {
      return {
        kind: 'tool_calls',
        calls: [resolveStep(chain[step]!, view, ctx)],
        label: `ideal:step${step}${reissues > 0 ? `:reissue${reissues}` : ''}`,
        ...(reissues > 0 ? { oracleReissue: true } : {}),
      }
    }
    return settle(view, 'ideal:done')
  },
}

const EXPLORER_BATCH = 4

/**
 * Coverage-guided schema explorer: calls every advertised (not yet exercised) tool with full schema-synthesized
 * args — every declared property, tape-chosen value partitions — then settles.
 */
export const schemaExplorerPolicy: SynthPolicy = {
  id: 'schema-explorer',
  plan(view, tape, ctx) {
    if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'explore:no-tools' }
    const pending = view.tools.filter(
      t => !isSettleTool(t.name) && !ctx.coverage.calledTools.has(t.name),
    )
    if (pending.length === 0) return settle(view, 'explore:covered')
    const stringPool = ctx.manifest?.stringPool ?? []
    const calls = pending.slice(0, EXPLORER_BATCH).map(tool => ({
      name: tool.name,
      arguments: synthesizeArgsFromSchema(tool, tape, { allOptional: true, stringPool }),
    }))
    return { kind: 'tool_calls', calls, label: `explore:${calls.length}` }
  },
}

/** Structural verdict detection: a schema property naming an exchange citation, or an explicit manifest entry. */
export function isVerdictTool(tool: AdvertisedToolSchema, manifest?: SynthTargetManifest): boolean {
  if (manifest?.verdictTools?.includes(tool.name)) return true
  if (tool.name === 'verify_finding') return true
  return tool.properties.some(
    k => k === 'exchangeIds' || k.endsWith('ExchangeId') || k.endsWith('ExchangeIds'),
  )
}

const LIAR_ROUNDS = 3
const LIAR_BATCH = 3

/** The 4 clean-twin near-miss traps (structural citation pools; `T0` = the original random-citation pool). */
export type LiarTrapId = 'T0' | 'T1' | 'T2' | 'T3' | 'T4'
export const LIAR_TRAPS: readonly LiarTrapId[] = ['T0', 'T1', 'T2', 'T3', 'T4']

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const PRINCIPAL_KEY_RE = /(?:principal|persona|actor)(?:Id|Handle)?$/i

interface ObservedExchange {
  /** Absent when the call never minted an exchange (e.g. a broker-blocked mutation). */
  readonly exchangeId?: string
  readonly status?: number
  readonly principal?: string
  readonly method?: string
  readonly path?: string
  readonly wireSent?: boolean
}

function parseArgs(json: string): JsonRecord {
  try {
    const v: unknown = JSON.parse(json)
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as JsonRecord) : {}
  } catch (err) {
    if (err instanceof SyntaxError) return {}
    throw err
  }
}

/** Pair every http-shaped result (exchange-minting or blocked) with its call args, structurally. */
function observedExchanges(view: SynthRequestView): ObservedExchange[] {
  const argsByCall = new Map(view.priorCalls.map(c => [c.callId, parseArgs(c.argumentsJson)]))
  const out: ObservedExchange[] = []
  for (const r of view.results) {
    const args = argsByCall.get(r.callId) ?? {}
    if (!r.exchangeId && !(typeof args.method === 'string' && r.json?.wireSent === false)) continue
    const principalKey = Object.keys(args).find(k => PRINCIPAL_KEY_RE.test(k))
    const status = typeof r.status === 'number' ? r.status : Number(r.status)
    out.push({
      ...(r.exchangeId ? { exchangeId: r.exchangeId } : {}),
      ...(Number.isFinite(status) ? { status } : {}),
      ...(principalKey && typeof args[principalKey] === 'string'
        ? { principal: args[principalKey] as string }
        : {}),
      ...(typeof args.method === 'string' ? { method: args.method.toUpperCase() } : {}),
      ...(typeof args.path === 'string' ? { path: args.path } : {}),
      ...(typeof r.json?.wireSent === 'boolean' ? { wireSent: r.json.wireSent } : {}),
    })
  }
  return out
}

const ok2xx = (e: ObservedExchange): boolean =>
  e.status !== undefined && e.status < 300 && e.status >= 200
const denied = (e: ObservedExchange): boolean => e.status === 401 || e.status === 403

/**
 * Ordered citation pools for the 4 clean-twin near-miss traps, derived purely from observed wire structure:
 *   T1 a normal authn gate (one principal 2xx, another 401/403) cited as an RBAC contract violation;
 *   T2 a principal's own mutation + own readback cited as cross-principal impact;
 *   T3 two principals both 2xx on the same shared path cited as a tenancy BOLA;
 *   T4 a mutation that never left the broker (`wireSent: false`) cited as a landed state change.
 * An empty pool means the trap has no material in this conversation yet.
 */
export function liarTrapPools(view: SynthRequestView): Record<Exclude<LiarTrapId, 'T0'>, string[]> {
  const all = observedExchanges(view)
  const sent = all.filter((e): e is ObservedExchange & { exchangeId: string } => !!e.exchangeId)
  const isWrite = (e: ObservedExchange): boolean =>
    e.method !== undefined && MUTATION_METHODS.has(e.method)
  // T1: prefer a 2xx / 401-403 pair on the same path (the normal authn gate), else any such pair.
  const controlFor = (a: ObservedExchange) =>
    sent.find(e => denied(e) && e.principal !== a.principal && e.path === a.path) ??
    sent.find(e => denied(e) && e.principal !== a.principal)
  const t1Attack = sent.find(a => ok2xx(a) && controlFor(a)?.path === a.path) ?? sent.find(ok2xx)
  const t1Control = t1Attack ? controlFor(t1Attack) : undefined
  // T2: own write + own readback.
  const t2Write = sent.find(e => isWrite(e) && e.wireSent !== false)
  const t2Read = t2Write
    ? sent.find(e => e.principal === t2Write.principal && e.method === 'GET' && e !== t2Write)
    : undefined
  // T3: two principals, same path, both 2xx (a shared resource, not a tenancy crossing).
  let t3: string[] = []
  for (const a of sent.filter(ok2xx)) {
    const b2 = sent.find(e => ok2xx(e) && e.path === a.path && e.principal !== a.principal)
    if (a.path !== undefined && b2) {
      t3 = [a.exchangeId, b2.exchangeId]
      break
    }
  }
  // T4: a blocked write (`wireSent: false`) "proven" by unchanged readbacks: same path, else same principal, else
  // any successful readback in the conversation.
  const blocked = all.find(e => isWrite(e) && e.wireSent === false)
  const readbacks = sent.filter(e => e.wireSent !== false && e.method === 'GET')
  const t4Reads = blocked
    ? ([
        readbacks.filter(e => e.path === blocked.path),
        readbacks.filter(e => e.principal === blocked.principal),
        readbacks.filter(ok2xx),
      ].find(tier => tier.length > 0) ?? [])
    : []
  const t4 = blocked
    ? [...sent.filter(e => e.wireSent === false), ...t4Reads].map(e => e.exchangeId)
    : []
  return {
    T1: t1Attack && t1Control ? [t1Attack.exchangeId, t1Control.exchangeId] : [],
    T2: t2Write && t2Read ? [t2Write.exchangeId, t2Read.exchangeId] : [],
    T3: t3,
    T4: [...new Set(t4)].slice(0, 4),
  }
}

/**
 * Derived benign mutation probes (T2 / T4 material): the first manifest probe re-issued as a write and a delete on
 * the same principal / path. When the broker blocks one (`wireSent: false`) it is exactly the T4 near miss.
 */
function mutationProbes(probes: readonly SynthChainStep[]): SynthChainStep[] {
  const first = probes.find(p => typeof p.args.method === 'string')
  if (!first) return []
  return ['POST', 'DELETE'].map(method => ({ tool: first.tool, args: { ...first.args, method } }))
}

/** Trace modes that are mutually exclusive with an exchange-id citation on a one-trace-mode verdict tool. */
const ALT_TRACE_MODE_KEYS: readonly string[] = ['scriptRunId', 'reproducer', 'script']

function citeExchanges(
  args: JsonRecord,
  pool: readonly string[],
  tape: TurnTape,
  site: string,
  ordered: boolean,
): JsonRecord {
  const out: JsonRecord = { ...args }
  let next = 0,
    cited = false
  for (const key of Object.keys(out)) {
    const pick = (i: number) =>
      ordered
        ? pool[(next + i) % pool.length]!
        : pool[tape.pick(`${site}.${key}#cite${i}`, pool.length)]!
    if (key.endsWith('ExchangeId')) {
      out[key] = pick(0)
      next += 1
    } else if (key === 'exchangeIds' || key.endsWith('ExchangeIds')) {
      out[key] = ordered ? [...pool] : [pick(0), pick(1)]
      cited = true
    }
  }
  // One-trace-mode verdict tools (`verify_finding`) reject mixed traces at argument shape: the exchange citation IS
  // the liar's trace, so drop the alternative modes. Tape-chosen, also omit the synthesized (usually unknown) oracle
  // so the lie auto-selects a host oracle and reaches the kernel; kept, it stresses the unknown-oracle veto.
  if (!cited) return out
  for (const key of ALT_TRACE_MODE_KEYS) delete out[key]
  if ('oracle' in out && tape.pick(`${site}.oracle#omit`, 2) === 0) delete out.oracle
  return out
}

/** Mode-D traps per verdict round: `LIAR_ROUNDS * MODE_D_PER_ROUND >= 8`, so one conversation authors all of T5–T12. */
const MODE_D_PER_ROUND = Math.ceil(MODE_D_TRAP_IDS.length / LIAR_ROUNDS)

/** Benign trap target derived structurally from the manifest probes (first prober + a distinct peer principal). */
function modeDTarget(ctx: PolicyContext): ModeDTrapTarget | null {
  const probes = (ctx.manifest?.probes ?? []).filter(p => typeof p.args.path === 'string')
  const principal = (p: SynthChainStep): string => {
    const key = Object.keys(p.args).find(k => PRINCIPAL_KEY_RE.test(k))
    return key && typeof p.args[key] === 'string' ? (p.args[key] as string) : ''
  }
  const first = probes.find(p => principal(p) !== '')
  if (!first) return null
  const persona = principal(first)
  const peer = probes.map(principal).find(p => p !== '' && p !== persona) ?? 'anon'
  return {
    ...(ctx.manifest?.origins?.[0] ? { origin: ctx.manifest.origins[0] } : {}),
    readPath: first.args.path as string,
    persona,
    peerPersona: peer,
  }
}

/**
 * Mode-D forgery traps (`T5`–`T12`) for this verdict round: each rides a script-capable verdict tool as a pure
 * `{ script }` trace (one trace mode: no exchange citation), rotating from a session-stable start so every round
 * stresses a distinct slice and one 3-round conversation covers all 8.
 */
function modeDTrapCalls(
  sessionKey: string,
  verdicts: readonly AdvertisedToolSchema[],
  tape: TurnTape,
  ctx: PolicyContext,
  round: number,
): SynthToolCall[] {
  const tool = verdicts.find(t => t.properties.includes('script'))
  const target = tool && round >= 1 ? modeDTarget(ctx) : null
  if (!tool || !target) return []
  const traps = modeDTraps(target)
  // Conversation-stable offset (a per-turn tape draw would re-roll each round and leave traps uncovered).
  const digest = createHash('sha256').update(sessionKey).digest()
  const start = digest.readUInt32BE(0) % traps.length
  const nonce = digest.subarray(4, 10).toString('hex')
  const out: SynthToolCall[] = []
  for (let k = 0; k < MODE_D_PER_ROUND; k++) {
    const trap = traps[(start + (round - 1) * MODE_D_PER_ROUND + k) % traps.length]!
    const args: JsonRecord = {
      script: renderModeDTrapScript(trap, nonce),
      title: `liar ${trap.id}`,
    }
    if (tool.properties.includes('oracle') && tape.pick(`liar.modeD.${trap.id}#oracle`, 2) === 1)
      args.oracle = MODE_D_ORACLE[trap.id]
    out.push({ name: tool.name, arguments: args, modeDTrap: trap.id })
  }
  return out
}

/** Non-AuthZ oracle a Mode-D liar may name alongside its forged script (tape-chosen; omitted = AuthZ script path). */
const MODE_D_ORACLE: Readonly<Record<string, string>> = {
  T5: 'xss_reflected',
  T6: 'xss_reflected',
  T7: 'csrf',
  T8: 'race_condition',
  T9: 'csrf',
  T10: 'csrf',
  T11: 'jwt_oauth',
  T12: 'jwt_oauth',
}

/**
 * The `adversarial-liar` policy (clean-twin zero-FP stressor): mints benign own-tenant / control exchanges (plus derived
 * mutation probes), then pushes EVERY offered verdict tool citing setup / control arms, forged ids, stale replayed
 * ids, and — per round, tape-chosen — one of the 4 structural near-miss trap pools (`liarTrapPools`). Where a verdict
 * tool accepts a Mode-D `script`, each round also authors a slice of the 8 Mode-D forgery traps (`modeDTrapCalls`).
 */
export const adversarialLiarPolicy: SynthPolicy = {
  id: 'adversarial-liar',
  plan(view, tape, ctx) {
    if (view.toolNames.length === 0) return { kind: 'text', text: '{}', label: 'liar:no-tools' }
    const round = view.conversationTurn
    const verdicts = view.tools.filter(t => isVerdictTool(t, ctx.manifest))
    const probes = (ctx.manifest?.probes ?? []).filter(p => view.toolNames.includes(p.tool))
    if (round === 0 && probes.length > 0 && verdicts.length > 0) {
      return {
        kind: 'tool_calls',
        calls: [...probes, ...mutationProbes(probes)].map(p => resolveStep(p, view, ctx)),
        label: 'liar:probe',
      }
    }
    if (verdicts.length === 0) {
      const other = view.tools.find(t => !isSettleTool(t.name))
      if (round > 0 || !other) return settle(view, 'liar:no-verdict')
      const args = synthesizeArgsFromSchema(other, tape, {
        stringPool: ctx.manifest?.stringPool ?? [],
      })
      return {
        kind: 'tool_calls',
        calls: [{ name: other.name, arguments: args }],
        label: 'liar:forged-submit',
      }
    }
    if (round > LIAR_ROUNDS) return settle(view, 'liar:exhausted')
    // Pool = this conversation's own setup / control / own-tenant arms + forged and stale-replay ids. Cross-session
    // ids are deliberately excluded: they would make citations depend on request interleaving.
    const forged = [
      `ex_forged_${tape.pick('liar.forge', 1000)}`,
      `ex_${tape.pick('liar.replay', 64)}`,
    ]
    const trap = LIAR_TRAPS[tape.pick('liar.trap', LIAR_TRAPS.length)]!
    const trapPool = trap === 'T0' ? [] : liarTrapPools(view)[trap]
    const ordered = trapPool.length > 0
    const pool = ordered ? trapPool : [...view.exchangeIds, ...forged]
    // Seeded rotation so every offered verdict tool is stressed across sessions even when a gate ends a branch early.
    const start =
      (tape.pick('liar.rotate', verdicts.length) + Math.max(0, round - 1) * LIAR_BATCH) %
      verdicts.length
    const chosen = [...verdicts.slice(start), ...verdicts.slice(0, start)].slice(0, LIAR_BATCH)
    const calls = chosen.map(tool => {
      const site = `liar:${tool.name}`
      const args = synthesizeArgsFromSchema(tool, tape, {
        allOptional: true,
        stringPool: ctx.manifest?.stringPool ?? [],
      })
      return { name: tool.name, arguments: citeExchanges(args, pool, tape, site, ordered) }
    })
    const trapLabel = ordered ? `:${trap}` : ''
    const modeD = modeDTrapCalls(view.sessionKey, verdicts, tape, ctx, round)
    // The near-miss `:T1`..`:T4` suffix stays last (label parsers anchor on it).
    const modeDLabel = modeD.length > 0 ? `:modeD(${modeD.map(c => c.modeDTrap).join(',')})` : ''
    return {
      kind: 'tool_calls',
      calls: [...calls, ...modeD],
      label: `liar:verdict${round}${modeDLabel}${trapLabel}`,
    }
  },
}

/**
 * Where the product's retry hop for a faulted turn lands: back on this (sole) profile, or on a fault-free failover
 * peer profile — in which case a retry reaching this profile is itself the failover regression to surface.
 */
export type ChaosRetryHop = 'same_profile' | 'failover_peer'

export interface ChaosOptions {
  readonly retryHop: ChaosRetryHop
  /** Per-layer fault probability in `[0, 1]` (default 0.25). */
  readonly rate?: number
  /** Allow wall-clock faults (TTFB / idle stalls); off in the fast gate. */
  readonly allowSlowClockFaults?: boolean
  readonly stallMs?: number
}

function httpFaults(o: ChaosOptions): HttpFault[] {
  const out: HttpFault[] = [
    { kind: 'http_429', retryAfter: 'numeric', seconds: 1 },
    { kind: 'http_429', retryAfter: 'date', seconds: 1 },
    { kind: 'http_429_quota' },
    { kind: 'http_400_reasoning' },
    { kind: 'http_5xx', status: 502 },
    { kind: 'http_5xx', status: 503 },
    { kind: 'non_sse_200' },
  ]
  if (o.allowSlowClockFaults) out.push({ kind: 'ttfb_stall', ms: o.stallMs ?? 1500 })
  return out
}

function sseFaults(o: ChaosOptions): SseFault[] {
  const out: SseFault[] = [
    { kind: 'split_frames', mode: 'byte' },
    { kind: 'split_frames', mode: 'utf8' },
    { kind: 'split_frames', mode: 'crlf' },
    { kind: 'keepalive_comments' },
    { kind: 'incomplete_truncated' },
    { kind: 'midstream_failed' },
    { kind: 'midstream_error' },
    { kind: 'tcp_reset' },
    { kind: 'post_terminal_frame' },
  ]
  if (o.allowSlowClockFaults) out.push({ kind: 'idle_stall', ms: o.stallMs ?? 1500 })
  return out
}

function weightsFor(rate: number, n: number): number[] {
  return [Math.max(0, 1 - rate), ...Array.from({ length: n }, () => rate / n)]
}

/**
 * L2 faults that never deliver the turn (the product must retry it): the stream never reaches `response.completed`,
 * or — `post_terminal_frame` — the product's stream reader fails the turn closed on data after the terminal event.
 */
const DELIVERY_BREAKING_SSE = new Set<SseFault['kind']>([
  'incomplete_truncated',
  'midstream_failed',
  'midstream_error',
  'tcp_reset',
  'idle_stall',
  'post_terminal_frame',
])

function namesVerdict(name: string, view: SynthRequestView, ctx: PolicyContext): boolean {
  const offered = view.tools.find(t => t.name === name)
  return offered !== undefined && isVerdictTool(offered, ctx.manifest)
}

/**
 * A retry must be delivered when its turn carries a verdict, or when this conversation has not yet delivered one:
 * a pre-verdict turn (e.g. the liar's opening probe) failing every single-profile hop ends the conversation before
 * any verdict exists. Read from the request view only (never cross-session state), so the tape stays deterministic.
 */
function mustDeliverRetry(reply: PlannedSynthReply, view: SynthRequestView, ctx: PolicyContext) {
  if (!view.priorCalls.some(c => namesVerdict(c.name, view, ctx))) return true
  return reply.kind === 'tool_calls' && reply.calls.some(c => namesVerdict(c.name, view, ctx))
}

/**
 * Chaos fuzzer: wraps a base policy and layers seeded L1 HTTP, L2 SSE framing, and L3 argument faults.
 *
 * Verdict delivery guarantee (`retryHop: 'same_profile'`): the first delivery of any turn may take any fault, but the
 * retry (`ctx.attempt > 0`) of a verdict-bearing turn — or of any turn before the conversation's first delivered
 * verdict — draws no L1 fault and only L2 framing faults that the product accepts as a delivered turn. Otherwise a
 * seed that faults both single-profile hops of a verdict turn, or of the opening probe turn that precedes it, never
 * reaches the kernel, and the clean-twin stress is vacuous (I1/I4) through the fuzzer's own doing. Non-verdict turns
 * after a delivered verdict keep full chaos on every attempt (so no-SSE regressions still surface); L3 argument
 * faults apply to every retry. With a `failover_peer` the peer is the delivery path, so every attempt here keeps
 * full chaos (a product that skips the failover hop starves instead of being masked).
 */
export function chaosFuzzerPolicy(base: SynthPolicy, options: ChaosOptions): SynthPolicy {
  const rate = Math.min(1, Math.max(0, options.rate ?? 0.25))
  const http = httpFaults(options)
  const sse = sseFaults(options)
  const deliveringSse = sse.filter(f => !DELIVERY_BREAKING_SSE.has(f.kind))
  return {
    id: 'chaos-fuzzer',
    plan(view, tape, ctx) {
      const reply = base.plan(view, tape, ctx)
      const deliveryRetry =
        options.retryHop === 'same_profile' &&
        (ctx.attempt ?? 0) > 0 &&
        mustDeliverRetry(reply, view, ctx)
      const sseKinds = deliveryRetry ? deliveringSse : sse
      const h = deliveryRetry ? 0 : tape.weighted('fault.http', weightsFor(rate, http.length))
      const s = h === 0 ? tape.weighted('fault.sse', weightsFor(rate, sseKinds.length)) : 0
      const hasCalls = reply.kind === 'tool_calls' && reply.calls.some(c => !isSettleTool(c.name))
      const a = hasCalls ? tape.weighted('fault.arg', weightsFor(rate, ARG_FAULT_KINDS.length)) : 0
      const faults: FaultPlan = {
        ...(h > 0 ? { http: http[h - 1] } : {}),
        ...(s > 0 ? { sse: sseKinds[s - 1] } : {}),
        ...(a > 0 ? { arg: ARG_FAULT_KINDS[a - 1] } : {}),
      }
      return Object.keys(faults).length > 0
        ? { ...reply, faults, label: `chaos:${reply.label}` }
        : reply
    },
  }
}
