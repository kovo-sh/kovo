/**
 * Stateful multi-step sequence & concurrency explorer (`kovo.exploreSequences` host primitive).
 *
 * The LLM declares a handful of wire steps (`WireEnvelopeInput`, decoded by `slot-codec.ts`), each labelled with its
 * workflow role — `setup` (runs first in every sequence, in the given order, creating fresh state), `act`, `mutate`,
 * `revoke` (declaring which steps it is meant to cut off) and `replay` (re-sends the exact wire bytes another step sent
 * earlier in the same sequence). Values flow between steps through RFC 6901 JSON Pointers into earlier JSON answers
 * (`bind: [{ slot, from: { step, pointer } }]`), patched into slots by the codec lens.
 *
 * The host enumerates bounded orderings of the non-setup steps — shortest first, seeded step order — and, after the
 * isolated single-step level, races each `act` / `mutate` step `raceWidth` copies wide (concurrently vs. sequentially,
 * each after a fresh setup). Every send goes through the shared `target-load-policy.ts` paced sender (AIMD pacing,
 * circuit breaker, no replay of non-idempotent writes); race width is clamped to the origin's in-flight ceiling.
 * Three structural anomalies are flagged, each keyed by `fingerprint()`:
 *
 *   - `revoke_ineffective`: after a `revoke` step answered 2xx, a step it declares in `affects` (or a replay of one)
 *     still answers 2xx with a fingerprint that step reached with no affecting revoke before it.
 *   - `race_divergence`: N identical concurrent copies answer a fingerprint multiset differing from N sequential copies
 *     (identical requests have exactly one sequential linearization, so any difference is non-linearizable).
 *   - `order_dependent_server_error`: a step answers >= 500 inside an ordering while it answered < 500 in isolation.
 *
 * Each anomaly is deduplicated by key, confirmed by one full re-run (non-reproducing witnesses are only counted as
 * `unconfirmed`), then `ddmin`-compacted over its step list to the shortest sequence that still reproduces exactly that
 * anomaly key — a lead for the LLM to verify through `kovo.prove` / `kovo.chain` / `kovo.raceFork`, never a verdict.
 * Deterministic under `seed` for a deterministic target; halts cleanly (never throws) on budget exhaustion, abort, an
 * open origin circuit or a transport failure.
 */
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type SlotValue,
  type WireEnvelopeInput,
  type WireEnvelopeOutput,
} from '../../protocol/slot-codec.ts'
import {
  resolveBrokerPerOriginConcurrencyCap,
  resolveBrokerPerOriginRpsCap,
} from '../../target-load-policy.ts'
import { ddmin } from './ddmin-compactor.ts'
import {
  createPacedSender,
  createSeededRng,
  fingerprint,
  type ExploreHaltReason,
  type FuzzPorts,
  type ResponseFingerprint,
  type SendResult,
} from './slot-grammar-fuzzer.ts'

// ── Steps ────────────────────────────────────────────────────────────────────────────────────────────────────────

export interface StepBinding {
  /** Slot path in this step's decoded request (`decodeWireEnvelope(request).leaves[].path`). */
  readonly slot: string
  /** RFC 6901 JSON Pointer into the JSON answer of an earlier step of the same sequence. */
  readonly from: { readonly step: string; readonly pointer: string }
}

export type SequenceStep =
  | {
      readonly role: 'setup' | 'act' | 'mutate'
      readonly id: string
      readonly request: WireEnvelopeInput
      readonly bind: readonly StepBinding[]
    }
  | {
      readonly role: 'revoke'
      readonly id: string
      readonly request: WireEnvelopeInput
      readonly bind: readonly StepBinding[]
      /** Step ids this revoke is meant to cut off (their later answers, and replays of them, are compared). */
      readonly affects: readonly string[]
    }
  | { readonly role: 'replay'; readonly id: string; readonly of: string }

export interface ExploreSequencesRequest {
  readonly steps: readonly SequenceStep[]
  readonly seed: number
  /** Origin whose `target-load-policy.ts` RPS / in-flight ceilings apply. */
  readonly origin: string
  readonly requestedRps: number
  /**
   * Operator budgets. `sends`: exploration wire sends (retries included). `compactSends`: wire sends shared by every
   * anomaly's confirmation re-run and ddmin compaction. `maxSequenceLength`: longest non-setup ordering explored.
   * `raceWidth`: concurrent copies per race (clamped to the origin's in-flight ceiling; below 2 disables races).
   */
  readonly budget: {
    readonly sends: number
    readonly compactSends: number
    readonly maxSequenceLength: number
    readonly raceWidth: number
  }
  readonly signal: AbortSignal
}

export type SequenceRejection =
  | { readonly kind: 'duplicate_step_id'; readonly id: string }
  | { readonly kind: 'unknown_step_reference'; readonly step: string; readonly reference: string }
  | { readonly kind: 'invalid_pointer'; readonly step: string; readonly pointer: string }
  | { readonly kind: 'invalid_request'; readonly step: string; readonly message: string }

export type SequenceAnomaly =
  | {
      readonly kind: 'revoke_ineffective'
      readonly revoke: string
      readonly step: string
      readonly fingerprint: ResponseFingerprint
    }
  | {
      readonly kind: 'race_divergence'
      readonly step: string
      readonly width: number
      readonly sequential: readonly string[]
      readonly concurrent: readonly string[]
    }
  | {
      readonly kind: 'order_dependent_server_error'
      readonly step: string
      readonly fingerprint: ResponseFingerprint
      readonly isolated: ResponseFingerprint
    }

/** A witness: setup + ordered steps (`race` = the raced step after `steps`, or none for a plain ordering). */
export interface SequenceWitness {
  readonly steps: readonly string[]
  readonly race:
    | { readonly kind: 'none' }
    | { readonly kind: 'race'; readonly step: string; readonly width: number }
}

export type SequenceCompaction =
  | { readonly kind: 'minimal'; readonly witness: SequenceWitness; readonly sends: number }
  | { readonly kind: 'budget_exhausted'; readonly witness: SequenceWitness; readonly sends: number }
  | {
      readonly kind: 'halted'
      readonly witness: SequenceWitness
      readonly sends: number
      readonly reason: ExploreHaltReason
    }

export interface SequenceAnomalyReport {
  readonly key: string
  readonly anomaly: SequenceAnomaly
  /** The ordering that first exhibited the anomaly. */
  readonly found: SequenceWitness
  readonly compaction: SequenceCompaction
}

export interface ExploreSequencesTelemetry {
  /** Every wire send: exploration, confirmation re-runs and compaction (retries included). */
  readonly sends: number
  readonly sequencesRun: number
  readonly racesRun: number
  readonly illFormedRuns: number
  readonly unconfirmedAnomalies: number
  readonly raceWidth: number
  readonly throttled: number
  readonly retriedServerErrors: number
  readonly finalRps: number
}

export type ExploreSequencesResult =
  | { readonly kind: 'rejected'; readonly reason: SequenceRejection }
  | {
      readonly kind: 'explored'
      /** `exhausted` = every ordering up to `maxSequenceLength` ran; `budget_spent` / `halted` stopped early. */
      readonly outcome:
        | { readonly kind: 'exhausted' }
        | { readonly kind: 'budget_spent' }
        | { readonly kind: 'halted'; readonly reason: ExploreHaltReason }
      readonly anomalies: readonly SequenceAnomalyReport[]
      readonly telemetry: ExploreSequencesTelemetry
    }

// ── Validation & JSON Pointer ────────────────────────────────────────────────────────────────────────────────────

/** RFC 6901 reference tokens of `pointer`, or null when it is not a valid pointer. */
function pointerTokens(pointer: string): string[] | null {
  if (pointer === '') return []
  if (!pointer.startsWith('/')) return null
  const tokens: string[] = []
  for (const raw of pointer.slice(1).split('/')) {
    let token = ''
    for (let i = 0; i < raw.length; i += 1) {
      if (raw[i] !== '~') {
        token += raw[i]
        continue
      }
      const next = raw[i + 1]
      if (next === '0') token += '~'
      else if (next === '1') token += '/'
      else return null
      i += 1
    }
    tokens.push(token)
  }
  return tokens
}

function resolvePointer(doc: unknown, tokens: readonly string[]): SlotValue | undefined {
  let node: unknown = doc
  for (const token of tokens) {
    if (Array.isArray(node)) {
      const index = Number(token)
      if (token === '' || !Number.isInteger(index) || String(index) !== token) return undefined
      node = node[index]
    } else if (typeof node === 'object' && node !== null && Object.hasOwn(node, token)) {
      node = (node as Record<string, unknown>)[token]
    } else {
      return undefined
    }
  }
  if (node === null || typeof node === 'string' || typeof node === 'boolean') return node
  return typeof node === 'number' && Number.isFinite(node) ? node : undefined
}

function validateSteps(steps: readonly SequenceStep[]): SequenceRejection | null {
  const ids = new Set<string>()
  for (const step of steps) {
    if (ids.has(step.id)) return { kind: 'duplicate_step_id', id: step.id }
    ids.add(step.id)
  }
  for (const step of steps) {
    const refs: string[] = []
    switch (step.role) {
      case 'replay':
        refs.push(step.of)
        break
      case 'revoke':
        refs.push(...step.affects)
      // falls through: a revoke also carries a request and bindings
      case 'setup':
      case 'act':
      case 'mutate':
        for (const b of step.bind) {
          refs.push(b.from.step)
          if (pointerTokens(b.from.pointer) === null)
            return { kind: 'invalid_pointer', step: step.id, pointer: b.from.pointer }
        }
        try {
          encodeWireEnvelope(decodeWireEnvelope(step.request))
        } catch (err) {
          return {
            kind: 'invalid_request',
            step: step.id,
            message: err instanceof Error ? err.message : String(err),
          }
        }
        break
      default: {
        const never: never = step
        throw new Error(`sequence-explorer: unhandled step ${JSON.stringify(never)}`)
      }
    }
    for (const ref of refs) {
      if (!ids.has(ref) || ref === step.id)
        return { kind: 'unknown_step_reference', step: step.id, reference: ref }
    }
  }
  return null
}

// ── Execution ────────────────────────────────────────────────────────────────────────────────────────────────────

interface Execution {
  readonly step: string
  /** The step whose request was sent (`of` for a replay). */
  readonly target: string
  readonly fingerprint: ResponseFingerprint
  /** Healthy (2xx) revokes earlier in the run that declare `target` in `affects`. */
  readonly revokedBy: readonly string[]
}

type RunResult =
  | {
      readonly kind: 'ran'
      readonly executions: readonly Execution[]
      readonly race: readonly Execution[]
    }
  | { readonly kind: 'ill_formed' }
  | { readonly kind: 'budget_exhausted' }
  | { readonly kind: 'halted'; readonly reason: ExploreHaltReason }

type Send = (request: WireEnvelopeOutput, budget: { remaining: number }) => Promise<SendResult>

const isHealthy = (fp: ResponseFingerprint): boolean => fp.status >= 200 && fp.status < 300

function parseJsonBody(body: string): unknown {
  try {
    return JSON.parse(body)
  } catch (err) {
    if (err instanceof SyntaxError) return undefined
    throw err
  }
}

/**
 * Run `witness` once from fresh setup state. `race.mode` selects whether the raced copies go out concurrently (one
 * `Promise.all` burst through the paced sender) or one after another.
 */
async function runWitness(
  stepsById: ReadonlyMap<string, SequenceStep>,
  witness: SequenceWitness,
  mode: 'concurrent' | 'sequential',
  send: Send,
  budget: { remaining: number },
): Promise<RunResult> {
  const bodies = new Map<string, unknown>()
  const sent = new Map<string, WireEnvelopeOutput>()
  const healthyRevokes: Extract<SequenceStep, { role: 'revoke' }>[] = []
  const executions: Execution[] = []

  const requestFor = (step: SequenceStep): WireEnvelopeOutput | null => {
    if (step.role === 'replay') return sent.get(step.of) ?? null
    let tree = decodeWireEnvelope(step.request)
    for (const b of step.bind) {
      if (!bodies.has(b.from.step)) return null
      const value = resolvePointer(bodies.get(b.from.step), pointerTokens(b.from.pointer) ?? [])
      if (value === undefined) return null
      try {
        tree = patchWireSlot(tree, b.slot, value)
      } catch (err) {
        if (err instanceof Error) return null
        throw err
      }
    }
    return encodeWireEnvelope(tree)
  }
  const record = (
    step: SequenceStep,
    wire: WireEnvelopeOutput,
    observed: Extract<SendResult, { kind: 'observed' }>,
  ) => {
    const fp = fingerprint(observed.observation, '')
    const target = step.role === 'replay' ? step.of : step.id
    bodies.set(step.id, parseJsonBody(observed.observation.body))
    sent.set(step.id, wire)
    const exec: Execution = {
      step: step.id,
      target,
      fingerprint: fp,
      revokedBy: healthyRevokes.filter(r => r.affects.includes(target)).map(r => r.id),
    }
    if (step.role === 'revoke' && isHealthy(fp)) healthyRevokes.push(step)
    return exec
  }

  for (const id of witness.steps) {
    const step = stepsById.get(id)!
    const wire = requestFor(step)
    if (wire === null) return { kind: 'ill_formed' }
    const result = await send(wire, budget)
    if (result.kind !== 'observed') return result
    executions.push(record(step, wire, result))
  }
  if (witness.race.kind === 'none') return { kind: 'ran', executions, race: [] }
  const raced = stepsById.get(witness.race.step)!
  const wire = requestFor(raced)
  if (wire === null) return { kind: 'ill_formed' }
  const copies = Array.from({ length: witness.race.width }, () => wire)
  const results: SendResult[] = []
  if (mode === 'concurrent') {
    results.push(...(await Promise.all(copies.map(w => send(w, budget)))))
  } else {
    for (const w of copies) {
      const r = await send(w, budget)
      results.push(r)
      if (r.kind !== 'observed') break
    }
  }
  const race: Execution[] = []
  for (const r of results) {
    if (r.kind !== 'observed') return r
    race.push(record(raced, wire, r))
  }
  return { kind: 'ran', executions, race }
}

// ── Anomaly detection ────────────────────────────────────────────────────────────────────────────────────────────

interface Observed {
  /** Fingerprint keys each step reached with no affecting revoke before it, restricted to 2xx answers. */
  readonly healthy: Map<string, Set<string>>
  /** Fingerprint of each step run alone after setup. */
  readonly isolated: Map<string, ResponseFingerprint>
}

function anomalyKey(a: SequenceAnomaly): string {
  switch (a.kind) {
    case 'revoke_ineffective':
      return `revoke_ineffective|${a.revoke}|${a.step}|${a.fingerprint.key}`
    case 'race_divergence':
      return `race_divergence|${a.step}|${a.width}|${a.sequential.join(',')}|${a.concurrent.join(',')}`
    case 'order_dependent_server_error':
      return `order_dependent_server_error|${a.step}|${a.fingerprint.key}`
    default: {
      const never: never = a
      throw new Error(`sequence-explorer: unhandled anomaly ${JSON.stringify(never)}`)
    }
  }
}

/** Learn from `executions` (no-revoke healthy keys first, so in-run baselines count) and list its anomalies. */
function sequenceAnomalies(
  executions: readonly Execution[],
  observed: Observed,
): SequenceAnomaly[] {
  for (const e of executions) {
    if (e.revokedBy.length > 0 || !isHealthy(e.fingerprint)) continue
    const keys = observed.healthy.get(e.target) ?? new Set<string>()
    keys.add(e.fingerprint.key)
    observed.healthy.set(e.target, keys)
  }
  const found: SequenceAnomaly[] = []
  for (const e of executions) {
    if (
      e.revokedBy.length > 0 &&
      isHealthy(e.fingerprint) &&
      observed.healthy.get(e.target)?.has(e.fingerprint.key)
    ) {
      for (const revoke of e.revokedBy)
        found.push({ kind: 'revoke_ineffective', revoke, step: e.step, fingerprint: e.fingerprint })
    }
    const isolated = observed.isolated.get(e.step)
    if (isolated !== undefined && e.fingerprint.status >= 500 && isolated.status < 500)
      found.push({
        kind: 'order_dependent_server_error',
        step: e.step,
        fingerprint: e.fingerprint,
        isolated,
      })
  }
  return found
}

const sortedKeys = (race: readonly Execution[]): string[] => race.map(e => e.fingerprint.key).sort()

// ── Ordering enumeration ─────────────────────────────────────────────────────────────────────────────────────────

/** Lazily yield every `length`-permutation of `ids` (lexicographic by position) where replays follow their source. */
function* orderings(
  ids: readonly string[],
  length: number,
  stepsById: ReadonlyMap<string, SequenceStep>,
  setupIds: ReadonlySet<string>,
): Generator<string[]> {
  const chosen: string[] = []
  const used = new Set<string>()
  function* extend(): Generator<string[]> {
    if (chosen.length === length) {
      yield [...chosen]
      return
    }
    for (const id of ids) {
      if (used.has(id)) continue
      const step = stepsById.get(id)!
      if (step.role === 'replay' && !setupIds.has(step.of) && !used.has(step.of)) continue
      chosen.push(id)
      used.add(id)
      yield* extend()
      chosen.pop()
      used.delete(id)
    }
  }
  yield* extend()
}

// ── Exploration ──────────────────────────────────────────────────────────────────────────────────────────────────

/** Run one budgeted, seeded stateful sequence & concurrency exploration. */
export async function exploreSequences(
  request: ExploreSequencesRequest,
  ports: FuzzPorts,
): Promise<ExploreSequencesResult> {
  const rejection = validateSteps(request.steps)
  if (rejection !== null) return { kind: 'rejected', reason: rejection }
  const stepsById = new Map(request.steps.map(s => [s.id, s]))
  const setup = request.steps.filter(s => s.role === 'setup').map(s => s.id)
  const setupIds = new Set(setup)
  const rng = createSeededRng(request.seed)
  const free = request.steps.filter(s => s.role !== 'setup').map(s => s.id)
  for (let i = free.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng.next() * (i + 1))
    ;[free[i], free[j]] = [free[j]!, free[i]!]
  }
  const raceWidth = Math.min(
    request.budget.raceWidth,
    resolveBrokerPerOriginConcurrencyCap(request.origin),
  )
  const sender = createPacedSender(
    ports,
    resolveBrokerPerOriginRpsCap(request.origin, request.requestedRps),
    request.signal,
  )
  const budget = { remaining: request.budget.sends }
  const observed: Observed = { healthy: new Map(), isolated: new Map() }
  const discovered = new Map<
    string,
    { readonly anomaly: SequenceAnomaly; readonly found: SequenceWitness }
  >()
  const counts = { sequencesRun: 0, racesRun: 0, illFormedRuns: 0 }
  let outcome:
    | { readonly kind: 'exhausted' }
    | { readonly kind: 'budget_spent' }
    | { readonly kind: 'halted'; readonly reason: ExploreHaltReason } = { kind: 'exhausted' }
  const note = (anomaly: SequenceAnomaly, found: SequenceWitness): void => {
    const key = anomalyKey(anomaly)
    if (!discovered.has(key)) discovered.set(key, { anomaly, found })
  }
  /** Returns false when exploration must stop (budget spent / halted). */
  const stopped = (r: RunResult): boolean => {
    if (r.kind === 'budget_exhausted') outcome = { kind: 'budget_spent' }
    else if (r.kind === 'halted') outcome = { kind: 'halted', reason: r.reason }
    else return false
    return true
  }

  const runOrdering = async (order: readonly string[]): Promise<boolean> => {
    const witness: SequenceWitness = { steps: [...setup, ...order], race: { kind: 'none' } }
    const r = await runWitness(stepsById, witness, 'sequential', sender.send, budget)
    if (stopped(r)) return false
    if (r.kind === 'ill_formed') {
      counts.illFormedRuns += 1
      return true
    }
    if (r.kind !== 'ran') return true
    counts.sequencesRun += 1
    if (order.length === 1)
      observed.isolated.set(order[0]!, r.executions[r.executions.length - 1]!.fingerprint)
    for (const a of sequenceAnomalies(r.executions, observed)) note(a, witness)
    return true
  }

  explore: {
    for (const order of orderings(free, 1, stepsById, setupIds))
      if (!(await runOrdering(order))) break explore
    if (raceWidth >= 2) {
      for (const id of free) {
        const step = stepsById.get(id)!
        if (step.role !== 'act' && step.role !== 'mutate') continue
        const witness: SequenceWitness = {
          steps: setup,
          race: { kind: 'race', step: id, width: raceWidth },
        }
        const race = await raceOnce(stepsById, witness, sender.send, budget)
        if (race.kind === 'stop') {
          stopped(race.run)
          break explore
        }
        if (race.kind === 'ill_formed') {
          counts.illFormedRuns += 1
          continue
        }
        counts.racesRun += 1
        if (race.anomaly !== null) note(race.anomaly, witness)
      }
    }
    for (let length = 2; length <= request.budget.maxSequenceLength; length += 1)
      for (const order of orderings(free, length, stepsById, setupIds))
        if (!(await runOrdering(order))) break explore
  }

  const compactBudget = { remaining: request.budget.compactSends }
  const anomalies: SequenceAnomalyReport[] = []
  let unconfirmedAnomalies = 0
  for (const [key, { anomaly, found }] of discovered) {
    const reproduce = reproducer(stepsById, key, observed, sender.send, compactBudget)
    const before = compactBudget.remaining
    const confirmed = await reproduce(found)
    const confirmSends = before - compactBudget.remaining
    if (confirmed.kind === 'differs') {
      unconfirmedAnomalies += 1
      continue
    }
    if (confirmed.kind === 'halt') {
      anomalies.push({
        key,
        anomaly,
        found,
        compaction: haltCompaction(found, confirmSends, confirmed.halt),
      })
      continue
    }
    const compaction = await compactWitness(found, reproduce, compactBudget)
    anomalies.push({
      key,
      anomaly,
      found,
      compaction: { ...compaction, sends: compaction.sends + confirmSends },
    })
  }
  return {
    kind: 'explored',
    outcome,
    anomalies,
    telemetry: {
      ...counts,
      sends: sender.telemetry.sends,
      unconfirmedAnomalies,
      raceWidth,
      throttled: sender.telemetry.throttled,
      retriedServerErrors: sender.telemetry.retriedServerErrors,
      finalRps: sender.rps(),
    },
  }
}

type RaceOutcome =
  | { readonly kind: 'stop'; readonly run: RunResult }
  | { readonly kind: 'ill_formed' }
  | { readonly kind: 'raced'; readonly anomaly: SequenceAnomaly | null }

/** Concurrent then sequential run of one race witness, each from fresh setup state. */
async function raceOnce(
  stepsById: ReadonlyMap<string, SequenceStep>,
  witness: SequenceWitness,
  send: Send,
  budget: { remaining: number },
): Promise<RaceOutcome> {
  if (witness.race.kind !== 'race')
    throw new Error('sequence-explorer: raceOnce needs a race witness')
  const concurrent = await runWitness(stepsById, witness, 'concurrent', send, budget)
  if (concurrent.kind === 'ill_formed') return { kind: 'ill_formed' }
  if (concurrent.kind !== 'ran') return { kind: 'stop', run: concurrent }
  const sequential = await runWitness(stepsById, witness, 'sequential', send, budget)
  if (sequential.kind === 'ill_formed') return { kind: 'ill_formed' }
  if (sequential.kind !== 'ran') return { kind: 'stop', run: sequential }
  const c = sortedKeys(concurrent.race)
  const s = sortedKeys(sequential.race)
  const same = c.length === s.length && c.every((k, i) => k === s[i])
  return {
    kind: 'raced',
    anomaly: same
      ? null
      : {
          kind: 'race_divergence',
          step: witness.race.step,
          width: witness.race.width,
          sequential: s,
          concurrent: c,
        },
  }
}

type HaltOutcome = {
  readonly kind: 'halt'
  readonly reason: string
  readonly halt: ExploreHaltReason | 'budget_exhausted'
}

/** Predicate: does re-running `witness` reproduce exactly anomaly `key`? */
function reproducer(
  stepsById: ReadonlyMap<string, SequenceStep>,
  key: string,
  observed: Observed,
  send: Send,
  budget: { remaining: number },
): (
  witness: SequenceWitness,
) => Promise<{ readonly kind: 'reproduces' } | { readonly kind: 'differs' } | HaltOutcome> {
  const halted = (r: RunResult): HaltOutcome | null => {
    if (r.kind === 'budget_exhausted')
      return { kind: 'halt', reason: 'budget_exhausted', halt: 'budget_exhausted' }
    if (r.kind === 'halted') return { kind: 'halt', reason: r.reason.kind, halt: r.reason }
    return null
  }
  return async witness => {
    if (witness.race.kind === 'race') {
      const race = await raceOnce(stepsById, witness, send, budget)
      if (race.kind === 'stop') return halted(race.run) ?? { kind: 'differs' }
      if (race.kind === 'ill_formed' || race.anomaly === null) return { kind: 'differs' }
      return anomalyKey(race.anomaly) === key ? { kind: 'reproduces' } : { kind: 'differs' }
    }
    const r = await runWitness(stepsById, witness, 'sequential', send, budget)
    const halt = halted(r)
    if (halt !== null) return halt
    if (r.kind !== 'ran') return { kind: 'differs' }
    // Re-runs only read the learned baselines: a compaction candidate must not teach itself a healthy key.
    const scratch: Observed = {
      healthy: new Map([...observed.healthy].map(([k, v]) => [k, new Set(v)])),
      isolated: observed.isolated,
    }
    return sequenceAnomalies(r.executions, scratch).some(a => anomalyKey(a) === key)
      ? { kind: 'reproduces' }
      : { kind: 'differs' }
  }
}

function haltCompaction(
  witness: SequenceWitness,
  sends: number,
  halt: ExploreHaltReason | 'budget_exhausted',
): SequenceCompaction {
  return halt === 'budget_exhausted'
    ? { kind: 'budget_exhausted', witness, sends }
    : { kind: 'halted', witness, sends, reason: halt }
}

/** `ddmin` over the witness step list (the raced step, when present, stays fixed). */
async function compactWitness(
  found: SequenceWitness,
  reproduce: ReturnType<typeof reproducer>,
  budget: { remaining: number },
): Promise<SequenceCompaction> {
  const start = budget.remaining
  let halt: ExploreHaltReason | 'budget_exhausted' | null = null
  const result = await ddmin<string>({
    items: found.steps,
    key: c => JSON.stringify(c),
    test: async candidate => {
      const outcome = await reproduce({ steps: candidate, race: found.race })
      if (outcome.kind !== 'halt') return outcome
      halt = outcome.halt
      return { kind: 'halt', reason: outcome.reason }
    },
  })
  const witness: SequenceWitness = { steps: result.items, race: found.race }
  const sends = start - budget.remaining
  if (result.kind === 'minimal') return { kind: 'minimal', witness, sends }
  if (halt === null)
    throw new Error(`sequence-explorer: ddmin halted without a recorded reason (${result.reason})`)
  return haltCompaction(witness, sends, halt)
}
