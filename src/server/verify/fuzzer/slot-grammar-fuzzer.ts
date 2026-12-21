/**
 * `SlotTree` grey-box CFG micro-fuzzer (`kovo.exploreGrammar` host primitive).
 *
 * The LLM supplies a compact Fuzzing-Book-style grammar (`{ start: '<id>', rules: { '<id>': ['<d>', '<d><id>'] } }`)
 * and one mutable scalar slot of a decoded wire envelope (`slot-codec.ts`). The host derives inputs from the
 * grammar under an explicit seed, patches them into the slot (framing preserved by the codec lens laws), sends them
 * sequentially through the caller's transport port under the `target-load-policy.ts` pacing/circuit rules, and keys
 * every observation by a structural response `fingerprint()`. Inputs reaching a not-yet-seen fingerprint form the
 * differential frontier; each witness is then `ddmin`-compacted to the smallest input that still reaches exactly
 * that fingerprint, so the model reads only minimal boundary-crossing inputs.
 *
 * Zero built-in input tables: every byte sent comes from the caller grammar. Deterministic under `seed` for a
 * deterministic target. Halts cleanly (never throws) on budget exhaustion, `AbortSignal`, an open origin circuit or a
 * transport failure.
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type SlotTree,
  type SlotValue,
  type WireEnvelopeInput,
  type WireEnvelopeOutput,
} from '../../protocol/slot-codec.ts'
import {
  classifyTargetLoadStatus,
  resolveBrokerPerOriginRpsCap,
  resolveThrottleCooldownMs,
  stepThrottlePacing,
  stepThrottleRecovery,
  TARGET_LOAD_POLICY_DEFAULTS,
} from '../../target-load-policy.ts'
import { parseRateLimitHeaders } from '../../boundary/transport/rate-limit-headers.ts'
import { isApplicationErrorStatus } from '../../boundary/transport/breaker-status-exemptions.ts'
import { ddmin, type DdminTestOutcome } from './ddmin-compactor.ts'

// ── Grammar ──────────────────────────────────────────────────────────────────────────────────────────────────────

/** Compact CFG: `<name>` tokens naming a defined rule are nonterminals; every other character is a terminal. */
export interface CfgGrammar {
  readonly start: string
  readonly rules: Readonly<Record<string, readonly string[]>>
}

type GrammarSymbol =
  | { readonly kind: 'terminal'; readonly text: string }
  | { readonly kind: 'nonterminal'; readonly name: string }

export interface CompiledGrammar {
  readonly start: string
  readonly rules: ReadonlyMap<string, readonly (readonly GrammarSymbol[])[]>
  /** Minimal derivation depth per nonterminal (finite for every rule of an accepted grammar). */
  readonly minDepth: ReadonlyMap<string, number>
}

export type GrammarRejection =
  | { readonly kind: 'undefined_start'; readonly start: string }
  | { readonly kind: 'empty_rule'; readonly rule: string }
  | { readonly kind: 'non_terminating'; readonly rules: readonly string[] }
  | { readonly kind: 'depth_below_minimum'; readonly minimum: number }

function parseExpansion(text: string, defined: ReadonlyMap<string, unknown>): GrammarSymbol[] {
  const out: GrammarSymbol[] = []
  let literal = ''
  let i = 0
  while (i < text.length) {
    if (text[i] === '<') {
      const close = text.indexOf('>', i + 1)
      const name = close === -1 ? '' : text.slice(i, close + 1)
      if (name !== '' && defined.has(name)) {
        if (literal !== '') out.push({ kind: 'terminal', text: literal })
        literal = ''
        out.push({ kind: 'nonterminal', name })
        i = close + 1
        continue
      }
    }
    literal += text[i]
    i += 1
  }
  if (literal !== '') out.push({ kind: 'terminal', text: literal })
  return out
}

export function compileGrammar(
  grammar: CfgGrammar,
  maxDerivationDepth: number,
):
  | { readonly kind: 'ok'; readonly grammar: CompiledGrammar }
  | { readonly kind: 'rejected'; readonly reason: GrammarRejection } {
  const raw = new Map(Object.entries(grammar.rules))
  if (!raw.has(grammar.start))
    return { kind: 'rejected', reason: { kind: 'undefined_start', start: grammar.start } }
  const rules = new Map<string, GrammarSymbol[][]>()
  for (const [name, expansions] of raw) {
    if (expansions.length === 0)
      return { kind: 'rejected', reason: { kind: 'empty_rule', rule: name } }
    rules.set(
      name,
      expansions.map(e => parseExpansion(e, raw)),
    )
  }
  const minDepth = new Map<string, number>()
  for (let changed = true; changed;) {
    changed = false
    for (const [name, expansions] of rules) {
      for (const symbols of expansions) {
        let depth = 1
        for (const s of symbols) {
          if (s.kind === 'terminal') continue
          const child = minDepth.get(s.name)
          depth = child === undefined ? Number.POSITIVE_INFINITY : Math.max(depth, child + 1)
        }
        const prev = minDepth.get(name)
        if (Number.isFinite(depth) && (prev === undefined || depth < prev)) {
          minDepth.set(name, depth)
          changed = true
        }
      }
    }
  }
  const stuck = [...rules.keys()].filter(r => !minDepth.has(r)).sort()
  if (stuck.length > 0)
    return { kind: 'rejected', reason: { kind: 'non_terminating', rules: stuck } }
  const minimum = minDepth.get(grammar.start)!
  if (maxDerivationDepth < minimum)
    return { kind: 'rejected', reason: { kind: 'depth_below_minimum', minimum } }
  return { kind: 'ok', grammar: { start: grammar.start, rules, minDepth } }
}

/** Derivation tree: one chosen expansion per nonterminal, terminals as leaves. */
export interface DerivationNode {
  readonly rule: string
  readonly children: readonly (DerivationNode | string)[]
}

/** Seeded mulberry32 PRNG: `next()` in `[0, 1)`. */
export function createSeededRng(seed: number): { readonly next: () => number } {
  let a = seed >>> 0
  return {
    next: () => {
      a = (a + 0x6d2b79f5) >>> 0
      let t = a
      t = Math.imul(t ^ (t >>> 15), t | 1)
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296
    },
  }
}

type Rng = ReturnType<typeof createSeededRng>

const pick = <T>(rng: Rng, items: readonly T[]): T => items[Math.floor(rng.next() * items.length)]!

function expansionDepth(g: CompiledGrammar, symbols: readonly GrammarSymbol[]): number {
  let depth = 1
  for (const s of symbols)
    if (s.kind === 'nonterminal') depth = Math.max(depth, g.minDepth.get(s.name)! + 1)
  return depth
}

/** Uniform expansion choice among the expansions still derivable within the remaining depth. */
export function derive(
  g: CompiledGrammar,
  rule: string,
  remaining: number,
  rng: Rng,
): DerivationNode {
  const viable = g.rules.get(rule)!.filter(e => expansionDepth(g, e) <= remaining)
  const symbols = pick(rng, viable)
  return {
    rule,
    children: symbols.map(s =>
      s.kind === 'terminal' ? s.text : derive(g, s.name, remaining - 1, rng),
    ),
  }
}

export function derivationText(node: DerivationNode): string {
  return node.children.map(c => (typeof c === 'string' ? c : derivationText(c))).join('')
}

/** Grammar-aware mutation: regenerate one uniformly chosen subtree from its own rule at its own depth. */
export function mutate(
  g: CompiledGrammar,
  root: DerivationNode,
  maxDepth: number,
  rng: Rng,
): DerivationNode {
  const sites: { readonly node: DerivationNode; readonly depth: number }[] = []
  const collect = (node: DerivationNode, depth: number): void => {
    sites.push({ node, depth })
    for (const c of node.children) if (typeof c !== 'string') collect(c, depth + 1)
  }
  collect(root, 0)
  const site = pick(rng, sites)
  const replacement = derive(g, site.node.rule, maxDepth - site.depth, rng)
  const rebuild = (node: DerivationNode): DerivationNode =>
    node === site.node
      ? replacement
      : {
          rule: node.rule,
          children: node.children.map(c => (typeof c === 'string' ? c : rebuild(c))),
        }
  return rebuild(root)
}

// ── Observation & fingerprint ────────────────────────────────────────────────────────────────────────────────────

export type ServerLogDelta =
  | { readonly kind: 'observed'; readonly lines: readonly string[] }
  | { readonly kind: 'unobserved' }

/** One target answer as seen through the caller transport. */
export interface FuzzObservation {
  readonly status: number
  readonly headers: Headers
  readonly body: string
  readonly serverLog: ServerLogDelta
}

export interface ResponseFingerprint {
  readonly key: string
  readonly status: number
  readonly bodyShape: string
  readonly lengthClass: number
  readonly errorLine: string
  readonly serverLog: string
}

export const shortHash = (text: string): string =>
  createHash('sha256').update(text).digest('hex').slice(0, 12)

/** Collapse every ASCII digit run to one `0` so ids, counters and timestamps never mint a new fingerprint. */
export function collapseDigits(text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i += 1) {
    const digit = text[i]! >= '0' && text[i]! <= '9'
    if (!digit) out += text[i]
    else if (i === 0 || !(text[i - 1]! >= '0' && text[i - 1]! <= '9')) out += '0'
  }
  return out
}

/** Type skeleton of a parsed JSON value: sorted object keys, element-shape union for arrays (length erased). */
function jsonShape(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return `[${[...new Set(value.map(jsonShape))].sort().join('|')}]`
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    )
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${jsonShape(v)}`).join(',')}}`
  }
  return typeof value
}

function bodyShapeOf(body: string): string {
  if (body === '') return 'empty'
  try {
    return `json:${shortHash(jsonShape(JSON.parse(body)))}`
  } catch (err) {
    if (err instanceof SyntaxError) return 'text'
    throw err
  }
}

/** Remove verbatim and JSON-escaped reflections of the sent input so echoing targets do not fake novelty. */
export function neutralizeReflection(body: string, reflected: string): string {
  if (reflected === '') return body
  const escaped = JSON.stringify(reflected).slice(1, -1)
  const once = body.split(reflected).join('')
  return escaped === reflected ? once : once.split(escaped).join('')
}

/**
 * Structural response fingerprint: status, JSON type skeleton (or `text` / `empty`), log2 length class, first
 * non-empty body line of an error answer, and the distinct server-log delta lines — all digit-collapsed and with
 * reflections of the sent input removed.
 */
export function fingerprint(
  observation: FuzzObservation,
  reflectedInput: string,
): ResponseFingerprint {
  const body = neutralizeReflection(observation.body, reflectedInput)
  const bodyShape = bodyShapeOf(body)
  const lengthClass = Math.floor(Math.log2(body.length + 1))
  const firstLine =
    body
      .split('\n')
      .map(l => l.trim())
      .find(l => l !== '') ?? ''
  const errorLine = observation.status >= 400 ? shortHash(collapseDigits(firstLine)) : 'none'
  const serverLog =
    observation.serverLog.kind === 'unobserved'
      ? 'unobserved'
      : shortHash(
          [
            ...new Set(
              observation.serverLog.lines.map(l =>
                collapseDigits(neutralizeReflection(l, reflectedInput)),
              ),
            ),
          ]
            .sort()
            .join('\n'),
        )
  const key = `${observation.status}|${bodyShape}|L${lengthClass}|E${errorLine}|G${serverLog}`
  return { key, status: observation.status, bodyShape, lengthClass, errorLine, serverLog }
}

// ── Exploration ──────────────────────────────────────────────────────────────────────────────────────────────────

/** Host transport + clock ports (the CLI binds `fetch` and the wall clock; tests bind loopback / virtual time). */
export interface FuzzPorts {
  readonly send: (request: WireEnvelopeOutput, signal: AbortSignal) => Promise<FuzzObservation>
  readonly now: () => number
  readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>
}

export interface ExploreGrammarRequest {
  readonly envelope: WireEnvelopeInput
  /** Slot path as listed by `decodeWireEnvelope(envelope).leaves[].path` (must be a mutable scalar). */
  readonly slot: string
  readonly grammar: CfgGrammar
  readonly seed: number
  /** Origin whose `target-load-policy.ts` RPS ceiling applies. */
  readonly origin: string
  readonly requestedRps: number
  /**
   * Operator budgets. `exploreSends`: exploration units — one per wire send (baseline and retries included) and one
   * per derivation that repeats an already-sent input or cannot be encoded into the slot (so a finite language
   * terminates). `compactSends`: wire sends shared by every witness's ddmin compaction.
   */
  readonly budget: {
    readonly exploreSends: number
    readonly compactSends: number
    readonly maxDerivationDepth: number
  }
  readonly signal: AbortSignal
}

export type ExploreHaltReason =
  | { readonly kind: 'aborted' }
  | {
      readonly kind: 'origin_circuit_open'
      readonly consecutiveFailures: number
      readonly lastStatus: number
    }
  | { readonly kind: 'transport_error'; readonly message: string }
  /** A non-idempotent request reached the target but answered 429/5xx: replaying it could duplicate a write. */
  | {
      readonly kind: 'non_idempotent_unreplayable'
      readonly method: string
      readonly status: number
    }

export type ExploreRejection =
  | { readonly kind: 'grammar'; readonly reason: GrammarRejection }
  | { readonly kind: 'slot'; readonly message: string }

export type WitnessCompaction =
  | { readonly kind: 'minimal'; readonly input: string; readonly sends: number }
  | { readonly kind: 'budget_exhausted'; readonly input: string; readonly sends: number }
  | {
      readonly kind: 'halted'
      readonly input: string
      readonly sends: number
      readonly reason: ExploreHaltReason
    }

export interface FrontierWitness {
  readonly fingerprint: ResponseFingerprint
  /** The derived input that first reached this fingerprint. */
  readonly derived: string
  readonly compaction: WitnessCompaction
  /** Wire request carrying the compacted input. */
  readonly request: WireEnvelopeOutput
}

export interface ExploreTelemetry {
  readonly sends: number
  readonly derivations: number
  readonly duplicateDerivations: number
  readonly unencodableDerivations: number
  readonly throttled: number
  readonly retriedServerErrors: number
  readonly finalRps: number
}

export type ExploreGrammarResult =
  | { readonly kind: 'rejected'; readonly reason: ExploreRejection }
  | {
      readonly kind: 'explored'
      /** `budget_spent` = exploration ran its full send budget; `halted` = stopped early (see reason). */
      readonly outcome:
        | { readonly kind: 'budget_spent' }
        | { readonly kind: 'halted'; readonly reason: ExploreHaltReason }
      readonly baseline: ResponseFingerprint
      readonly frontier: readonly FrontierWitness[]
      readonly telemetry: ExploreTelemetry
    }
  | {
      readonly kind: 'halted_before_baseline'
      readonly reason: ExploreHaltReason | { readonly kind: 'budget_exhausted' }
    }

export type SendResult =
  | { readonly kind: 'observed'; readonly observation: FuzzObservation }
  | { readonly kind: 'budget_exhausted' }
  | { readonly kind: 'halted'; readonly reason: ExploreHaltReason }

/** Preserve the original scalar type when the derived text round-trips into it; otherwise send the text. */
function coerceToSlotType(original: SlotValue | undefined, text: string): SlotValue {
  if (typeof original === 'number' && text.trim() !== '' && Number.isFinite(Number(text)))
    return Number(text)
  if (typeof original === 'boolean' && (text === 'true' || text === 'false')) return text === 'true'
  return text
}

/**
 * Sequential, load-policy-respecting sender. 429 answers pace the origin (AIMD halving via `stepThrottlePacing`,
 * cooldown via `resolveThrottleCooldownMs` / declared reset); origin-down and non-exempt 5xx answers back off with the
 * doubling circuit backoff until `circuit5xxThreshold` consecutive failures open the circuit. Only idempotent methods
 * (GET/HEAD/OPTIONS, the transport's own replay rule) are retried: a non-idempotent request that reached the target
 * halts with `non_idempotent_unreplayable` instead of replaying a possible write. Plain 500/501 are application
 * evidence (`isApplicationErrorStatus`, the broker's single exemption owner): always observed, never a breaker trip.
 * Healthy answers reset the backoff and step AIMD recovery. Every send — retries included — spends one unit of the
 * active budget. Any halt (open circuit, transport failure, unreplayable answer) latches: every later send — ddmin
 * compaction included — returns the same halt without touching the origin.
 */
export function createPacedSender(ports: FuzzPorts, configuredRps: number, signal: AbortSignal) {
  const d = TARGET_LOAD_POLICY_DEFAULTS
  let adaptiveRps = configuredRps
  let lastStepAt = ports.now()
  let nextSendAt = ports.now()
  let echoCredit = 0
  let backoffMs: number = d.circuitBackoffBaseMs
  let consecutiveServerFailures = 0
  let latched: ExploreHaltReason | null = null
  const halt = (reason: ExploreHaltReason): SendResult => {
    latched = reason
    return { kind: 'halted', reason }
  }
  const telemetry = { sends: 0, throttled: 0, retriedServerErrors: 0 }

  const send = async (
    request: WireEnvelopeOutput,
    budget: { remaining: number },
  ): Promise<SendResult> => {
    const method = request.method.toUpperCase()
    const idempotent = method === 'GET' || method === 'HEAD' || method === 'OPTIONS'
    for (;;) {
      if (latched !== null) return { kind: 'halted', reason: latched }
      if (signal.aborted) return { kind: 'halted', reason: { kind: 'aborted' } }
      if (budget.remaining <= 0) return { kind: 'budget_exhausted' }
      const wait = nextSendAt - ports.now()
      if (wait > 0) await ports.sleep(wait, signal)
      if (signal.aborted) return { kind: 'halted', reason: { kind: 'aborted' } }
      budget.remaining -= 1
      telemetry.sends += 1
      let observation: FuzzObservation
      try {
        observation = await ports.send(request, signal)
      } catch (err) {
        if (signal.aborted) return { kind: 'halted', reason: { kind: 'aborted' } }
        return halt({
          kind: 'transport_error',
          message: err instanceof Error ? err.message : String(err),
        })
      }
      const now = ports.now()
      nextSendAt = now + 1000 / adaptiveRps
      const declared = parseRateLimitHeaders(
        Object.fromEntries(observation.headers) satisfies IncomingHttpHeaders,
        now,
      )
      const statusClass = classifyTargetLoadStatus(observation.status)
      switch (statusClass) {
        case 'throttled': {
          telemetry.throttled += 1
          const step = stepThrottlePacing({ echoCredit, othersInFlight: 0 })
          echoCredit = step.echoCredit
          if (step.pacing === 'pace') {
            adaptiveRps = Math.max(1, adaptiveRps / 2)
            lastStepAt = now
          }
          nextSendAt =
            now +
            Math.max(
              1000 / adaptiveRps,
              resolveThrottleCooldownMs({ backoffMs, declaredResetSec: declared.resetSec }),
            )
          backoffMs = Math.min(d.circuitBackoffMaxMs, backoffMs * 2)
          if (!idempotent)
            return halt({ kind: 'non_idempotent_unreplayable', method, status: observation.status })
          continue
        }
        case 'origin_down':
        case 'transient': {
          if (statusClass === 'transient' && isApplicationErrorStatus(observation.status))
            return { kind: 'observed', observation }
          consecutiveServerFailures += 1
          if (consecutiveServerFailures >= d.circuit5xxThreshold) {
            return halt({
              kind: 'origin_circuit_open',
              consecutiveFailures: consecutiveServerFailures,
              lastStatus: observation.status,
            })
          }
          if (!idempotent)
            return halt({ kind: 'non_idempotent_unreplayable', method, status: observation.status })
          telemetry.retriedServerErrors += 1
          nextSendAt =
            now + resolveThrottleCooldownMs({ backoffMs, declaredResetSec: declared.resetSec })
          backoffMs = Math.min(d.circuitBackoffMaxMs, backoffMs * 2)
          continue
        }
        case 'client_error':
        case 'healthy': {
          consecutiveServerFailures = 0
          backoffMs = d.circuitBackoffBaseMs
          const recovered = stepThrottleRecovery({
            adaptiveRps,
            configuredRps,
            lastStepAt,
            now,
            declaredPolicy: declared.policy,
          })
          adaptiveRps = recovered.adaptiveRps ?? configuredRps
          lastStepAt = recovered.stepAt
          return { kind: 'observed', observation }
        }
        default: {
          const never: never = statusClass
          throw new Error(
            `slot-grammar-fuzzer: unhandled target-load status class ${String(never)}`,
          )
        }
      }
    }
  }
  return { send, telemetry, rps: () => adaptiveRps }
}

/** Run one budgeted, seeded grammar exploration over `request.slot`. */
export async function exploreGrammar(
  request: ExploreGrammarRequest,
  ports: FuzzPorts,
): Promise<ExploreGrammarResult> {
  const compiled = compileGrammar(request.grammar, request.budget.maxDerivationDepth)
  if (compiled.kind === 'rejected')
    return { kind: 'rejected', reason: { kind: 'grammar', reason: compiled.reason } }
  const g = compiled.grammar
  const tree: SlotTree = decodeWireEnvelope(request.envelope)
  const slotNode = tree.nodes.get(request.slot)
  if (slotNode === undefined || slotNode.kind !== 'scalar' || !slotNode.mutable) {
    const known = tree.leaves.filter(l => l.mutable && l.kind === 'scalar').map(l => l.path)
    return {
      kind: 'rejected',
      reason: {
        kind: 'slot',
        message: `slot "${request.slot}" is not a mutable scalar slot; mutable slots: ${JSON.stringify(known)}`,
      },
    }
  }
  const requestFor = (text: string): WireEnvelopeOutput | { readonly error: string } => {
    try {
      return encodeWireEnvelope(
        patchWireSlot(tree, request.slot, coerceToSlotType(slotNode.value, text)),
      )
    } catch (err) {
      return { error: err instanceof Error ? err.message : String(err) }
    }
  }
  const probe = requestFor(String(slotNode.value ?? ''))
  if ('error' in probe) return { kind: 'rejected', reason: { kind: 'slot', message: probe.error } }

  const configuredRps = resolveBrokerPerOriginRpsCap(request.origin, request.requestedRps)
  const sender = createPacedSender(ports, configuredRps, request.signal)
  const rng = createSeededRng(request.seed)
  const exploreBudget = { remaining: request.budget.exploreSends }

  const baselineSend = await sender.send(encodeWireEnvelope(tree), exploreBudget)
  if (baselineSend.kind !== 'observed') {
    return {
      kind: 'halted_before_baseline',
      reason: baselineSend.kind === 'halted' ? baselineSend.reason : { kind: 'budget_exhausted' },
    }
  }
  const baseline = fingerprint(baselineSend.observation, '')
  const seen = new Set<string>([baseline.key])
  const tried = new Set<string>()
  const corpus: DerivationNode[] = []
  const discovered: { readonly fingerprint: ResponseFingerprint; readonly derived: string }[] = []
  let derivations = 0
  let duplicateDerivations = 0
  let unencodableDerivations = 0
  let outcome:
    | { readonly kind: 'budget_spent' }
    | { readonly kind: 'halted'; readonly reason: ExploreHaltReason } = { kind: 'budget_spent' }

  explore: while (exploreBudget.remaining > 0) {
    const node =
      corpus.length > 0 && rng.next() < 0.5
        ? mutate(g, pick(rng, corpus), request.budget.maxDerivationDepth, rng)
        : derive(g, g.start, request.budget.maxDerivationDepth, rng)
    derivations += 1
    const text = derivationText(node)
    if (tried.has(text)) {
      duplicateDerivations += 1
      exploreBudget.remaining -= 1
      continue
    }
    tried.add(text)
    const wire = requestFor(text)
    if ('error' in wire) {
      unencodableDerivations += 1
      exploreBudget.remaining -= 1
      continue
    }
    const sent = await sender.send(wire, exploreBudget)
    switch (sent.kind) {
      case 'budget_exhausted':
        break explore
      case 'halted':
        outcome = { kind: 'halted', reason: sent.reason }
        break explore
      case 'observed': {
        const fp = fingerprint(sent.observation, text)
        if (!seen.has(fp.key)) {
          seen.add(fp.key)
          corpus.push(node)
          discovered.push({ fingerprint: fp, derived: text })
        }
        break
      }
      default: {
        const never: never = sent
        throw new Error(`slot-grammar-fuzzer: unhandled send result ${JSON.stringify(never)}`)
      }
    }
  }

  const compactBudget = { remaining: request.budget.compactSends }
  const frontier: FrontierWitness[] = []
  for (const witness of discovered) {
    const compaction = await compactWitness(witness, requestFor, sender.send, compactBudget)
    const wire = requestFor(compaction.input)
    // ddmin only keeps candidates that were sent (hence encodable) or the encodable derived input itself.
    if ('error' in wire)
      throw new Error(`slot-grammar-fuzzer: compacted witness no longer encodes: ${wire.error}`)
    frontier.push({ ...witness, compaction, request: wire })
  }
  return {
    kind: 'explored',
    outcome,
    baseline,
    frontier,
    telemetry: {
      ...sender.telemetry,
      derivations,
      duplicateDerivations,
      unencodableDerivations,
      finalRps: sender.rps(),
    },
  }
}

/** `ddmin` over the witness characters, preserving exactly the witness fingerprint. */
async function compactWitness(
  witness: { readonly fingerprint: ResponseFingerprint; readonly derived: string },
  requestFor: (text: string) => WireEnvelopeOutput | { readonly error: string },
  send: (request: WireEnvelopeOutput, budget: { remaining: number }) => Promise<SendResult>,
  budget: { remaining: number },
): Promise<WitnessCompaction> {
  let sends = 0
  let exhausted = false
  let haltReason: ExploreHaltReason | null = null
  const result = await ddmin<string>({
    items: [...witness.derived],
    key: c => c.join(''),
    test: async (candidate): Promise<DdminTestOutcome> => {
      const text = candidate.join('')
      const wire = requestFor(text)
      if ('error' in wire) return { kind: 'differs' }
      const before = budget.remaining
      const sent = await send(wire, budget)
      sends += before - budget.remaining
      switch (sent.kind) {
        case 'budget_exhausted':
          exhausted = true
          return { kind: 'halt', reason: 'budget_exhausted' }
        case 'halted':
          haltReason = sent.reason
          return { kind: 'halt', reason: sent.reason.kind }
        case 'observed':
          return fingerprint(sent.observation, text).key === witness.fingerprint.key
            ? { kind: 'reproduces' }
            : { kind: 'differs' }
        default: {
          const never: never = sent
          throw new Error(`slot-grammar-fuzzer: unhandled send result ${JSON.stringify(never)}`)
        }
      }
    },
  })
  const input = result.items.join('')
  if (result.kind === 'minimal') return { kind: 'minimal', input, sends }
  if (haltReason !== null) return { kind: 'halted', input, sends, reason: haltReason }
  if (exhausted) return { kind: 'budget_exhausted', input, sends }
  throw new Error(`slot-grammar-fuzzer: ddmin halted without a recorded reason (${result.reason})`)
}
