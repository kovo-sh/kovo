/**
 * Claude Code `stream-json` (NDJSON) / single `json` frame inspector + line-buffered stream parser for
 * `scripts/dispatch-worker.mjs` (extracted from the dispatcher to keep it under its size ratchet).
 *
 * Fail closed immediately on: a root model downgrade (init / assistant / stream_event / canonicalModel /
 * modelUsage not matching the pinned model), a non-Claude subagent model, `safety_stops > 0` /
 * `fallback_credit` on ANY frame, a root `is_error` / error result, or a refusal stop.
 *
 * A `<synthetic>` gateway placeholder frame (root or subagent) is DEFERRED, never an immediate kill: it is
 * counted in `state.syntheticFrames` and the root result frame / close handler classifies the session
 * (`is_error` or no result -> the in-worker transient retry; a real assistant frame then a clean result ->
 * clean). A root synthetic frame never followed by a real assistant frame (a bare result, or end of stream)
 * surfaces as the typed `model_mismatch:assistant:<synthetic>` signal (`transient_synthetic`).
 *
 * The typed violation builders come from `scripts/lib/dispatch-outcome.mts` via `FrameInspectorDeps`
 * (dispatch-worker binds them), so this module stays free of the
 * dispatcher. Self-check runs shown by the session's tool results are collected for the DONE line (worker-cost.mts).
 */
import { StringDecoder } from 'node:string_decoder'
import { frameSelfCheckRuns, type SelfCheckRun } from './worker-cost.mts'

/** Subagent frames (`parent_tool_use_id` set) may run any Anthropic Claude model, never a foreign one. */
export const SUBAGENT_MODEL_RE = /^claude-/i

export interface ViolationSignal {
  readonly kind: string
  readonly detail: Readonly<Record<string, unknown>>
}

export interface Violation {
  readonly reason: string
  readonly signals: readonly ViolationSignal[]
}

export interface SubagentCounter {
  observe(frame: unknown): void
  count(): number
}

export interface FrameInspectorDeps {
  readonly expectedModel: string
  /** The gateway placeholder model id (`SYNTHETIC_MODEL`). */
  readonly syntheticModel: string
  readonly violationSignal: (kind: string, detail?: Record<string, unknown>) => ViolationSignal
  readonly makeViolation: (signals: readonly ViolationSignal[]) => Violation
  readonly createSubagentInvocationCounter: () => SubagentCounter
}

export interface FrameState {
  frames: number
  detectedModels: string[]
  subagentModels: string[]
  subagentInvocations: number
  safetyStops: number
  fallbackCredit: unknown
  /** `<synthetic>` placeholder frames seen (root + subagent); deferred, never an immediate kill. */
  syntheticFrames: number
  sawResult: boolean
  sawCleanResult: boolean
  resultText: string | null
  selfCheckRuns: SelfCheckRun[]
  violation: Violation | null
}

export interface FrameInspector {
  readonly state: FrameState
  inspect(frame: unknown): Violation | null
  /** End-of-stream: an unrecovered root `<synthetic>` frame with no result becomes the deferred violation. */
  finish(): Violation | null
}

export interface StreamParser {
  readonly state: FrameState
  push(chunk: string | Buffer): Violation | null
  end(): Violation | null
  unparsedLineCount(): number
}

type Frame = Record<string, any>

/**
 * True when `modelId` is the pinned model or a dated/variant suffix of it
 * (`claude-opus-5-6-20261101`, `claude-opus-5-6[1m]`). Any other version
 * (`claude-opus-4-8`) or family (`sonnet`, `haiku`) is rejected.
 */
export function isExpectedModel(modelId: unknown, expectedModel: unknown): boolean {
  if (typeof modelId !== 'string' || typeof expectedModel !== 'string' || !expectedModel)
    return false
  return (
    modelId === expectedModel ||
    modelId.startsWith(`${expectedModel}-`) ||
    modelId.startsWith(`${expectedModel}[`)
  )
}

function finiteNumber(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined
}

/** Stateful inspector: `inspect(frame)` returns the first violation (sticky) or null. */
export function createFrameInspector(deps: FrameInspectorDeps): FrameInspector {
  const { expectedModel, syntheticModel, violationSignal, makeViolation } = deps
  const state: FrameState = {
    frames: 0,
    detectedModels: [],
    subagentModels: [],
    subagentInvocations: 0,
    safetyStops: 0,
    fallbackCredit: null,
    syntheticFrames: 0,
    sawResult: false,
    sawCleanResult: false,
    resultText: null,
    selfCheckRuns: [],
    violation: null,
  }
  // A root `<synthetic>` frame not (yet) followed by a real assistant frame or a result.
  let pendingSynthetic = false

  const subagentCounter = deps.createSubagentInvocationCounter()
  const noteModel = (m: string) => {
    if (m && !state.detectedModels.includes(m)) state.detectedModels.push(m)
  }
  const checkModel = (m: unknown, where: string, reasons: ViolationSignal[]) => {
    if (typeof m !== 'string' || !m) return
    noteModel(m)
    if (!isExpectedModel(m, expectedModel))
      reasons.push(violationSignal('model_mismatch', { where, model: m }))
  }
  // Subagent frames may run any Claude model (fast Explore/Agent subagents); never a foreign one.
  const checkSubagentModel = (m: unknown, where: string, reasons: ViolationSignal[]) => {
    if (typeof m !== 'string' || !m) return
    if (!SUBAGENT_MODEL_RE.test(m)) {
      noteModel(m)
      reasons.push(violationSignal('model_mismatch', { where: `subagent.${where}`, model: m }))
    } else if (!state.subagentModels.includes(m)) {
      state.subagentModels.push(m)
    }
  }
  // Root `modelUsage` aggregates subagent usage too: a non-pinned key passes only when it was
  // already observed on a subagent frame (a silent root downgrade never appears there), or it is the
  // `<synthetic>` placeholder of frames this inspector already counted and deferred.
  const checkUsageModel = (m: unknown, where: string, reasons: ViolationSignal[]) => {
    if (typeof m !== 'string' || !m || isExpectedModel(m, expectedModel))
      return checkModel(m, where, reasons)
    if (m === syntheticModel && state.syntheticFrames > 0) return
    if (state.subagentModels.some(s => isExpectedModel(m, s) || isExpectedModel(s, m))) return
    checkModel(m, where, reasons)
  }
  // safety_stops / fallback_credit are enforced on EVERY frame (root, subagent, and `<synthetic>`).
  const checkStops = (frame: Frame, reasons: ViolationSignal[]) => {
    const usages = [frame, frame.usage, frame.message?.usage]
    const stops = Math.max(0, ...usages.map(u => finiteNumber(u?.safety_stops) ?? 0))
    if (stops > 0) {
      state.safetyStops = Math.max(state.safetyStops, stops)
      reasons.push(violationSignal('safety_stops', { count: stops }))
    }
    const credit = usages.map(u => u?.fallback_credit).find(c => c != null)
    if (credit != null) {
      state.fallbackCredit = credit
      reasons.push(violationSignal('fallback_credit'))
    }
  }
  const inspectResult = (frame: Frame, reasons: ViolationSignal[]) => {
    state.sawResult = true
    // A root `<synthetic>` frame never followed by a real assistant frame is unrecovered even when
    // the result frame itself looks clean: the session never got a real model turn.
    const unrecoveredSynthetic = pendingSynthetic
    pendingSynthetic = false
    if (typeof frame.result === 'string') state.resultText = frame.result
    const subtype = typeof frame.subtype === 'string' ? frame.subtype : ''
    if (frame.is_error === true) {
      reasons.push(violationSignal('is_error', { subtype: subtype || 'unknown' }))
    } else if (/error|refus/i.test(subtype) && (frame.status === 'error' || frame.error != null)) {
      reasons.push(violationSignal('result_error', { subtype }))
    }
    if (frame.stop_reason === 'refusal') reasons.push(violationSignal('refusal'))
    if (frame.modelUsage && typeof frame.modelUsage === 'object') {
      for (const [key, entry] of Object.entries(frame.modelUsage as Record<string, Frame | null>)) {
        checkUsageModel(key, 'modelUsage', reasons)
        checkUsageModel(entry?.canonicalModel, 'modelUsage.canonicalModel', reasons)
      }
    }
    // A real stop/error on the result frame classifies alone; otherwise the bare synthetic is unrecovered.
    if (reasons.length === 0 && unrecoveredSynthetic)
      reasons.push(violationSignal('model_mismatch', { where: 'assistant', model: syntheticModel }))
    if (reasons.length === 0) state.sawCleanResult = true
  }

  function inspectOne(frame: unknown) {
    if (!frame || typeof frame !== 'object') return
    const f = frame as Frame
    state.frames++
    state.selfCheckRuns.push(...frameSelfCheckRuns(f))
    subagentCounter.observe(f)
    state.subagentInvocations = subagentCounter.count()
    const reasons: ViolationSignal[] = []
    const type = f.type
    const isSubagentFrame =
      typeof f.parent_tool_use_id === 'string' && f.parent_tool_use_id.length > 0
    const check = isSubagentFrame ? checkSubagentModel : checkModel

    if (type === 'system' && f.subtype === 'init') check(f.model, 'init', reasons)
    if (type === 'assistant') {
      const model = f.message?.model
      if (model === syntheticModel) {
        state.syntheticFrames++
        if (!isSubagentFrame) pendingSynthetic = true
      } else {
        check(model, 'assistant', reasons)
        if (!isSubagentFrame && typeof model === 'string' && model) pendingSynthetic = false
      }
    }
    if (type === 'stream_event' && f.event?.type === 'message_start') {
      check(f.event.message?.model, 'stream_event', reasons)
    }
    check(f.canonicalModel, `${type ?? 'frame'}.canonicalModel`, reasons)
    checkStops(f, reasons)
    if (type === 'result' && !isSubagentFrame) inspectResult(f, reasons)

    if (reasons.length > 0 && !state.violation) state.violation = makeViolation(reasons)
  }

  function inspect(frame: unknown): Violation | null {
    if (state.violation) return state.violation
    if (Array.isArray(frame)) {
      for (const f of frame) {
        inspectOne(f)
        if (state.violation) break
      }
    } else {
      inspectOne(frame)
    }
    return state.violation
  }

  function finish(): Violation | null {
    if (!state.violation && pendingSynthetic && !state.sawResult) {
      const signal = violationSignal('model_mismatch', {
        where: 'assistant',
        model: syntheticModel,
      })
      state.violation = makeViolation([signal])
    }
    return state.violation
  }

  return { state, inspect, finish }
}

/**
 * Line-buffered stdout parser feeding a frame inspector. `push(chunk)` and `end()` return the sticky
 * violation or null. Non-JSON lines are kept so a pretty-printed single `json` object can still be parsed
 * at end of stream.
 */
export function createStreamParser(deps: FrameInspectorDeps): StreamParser {
  const inspector = createFrameInspector(deps)
  const decoder = new StringDecoder('utf8')
  let buffer = ''
  const unparsed: string[] = []

  const handleLine = (line: string) => {
    const trimmed = line.trim()
    if (!trimmed) return
    let frame: unknown
    try {
      frame = JSON.parse(trimmed)
    } catch {
      unparsed.push(line) // kept for the end-of-stream multi-line JSON parse below
      return
    }
    inspector.inspect(frame)
  }

  function push(chunk: string | Buffer): Violation | null {
    buffer += typeof chunk === 'string' ? chunk : decoder.write(chunk)
    let nl
    while ((nl = buffer.indexOf('\n')) !== -1) {
      handleLine(buffer.slice(0, nl))
      buffer = buffer.slice(nl + 1)
      if (inspector.state.violation) break
    }
    return inspector.state.violation
  }

  function end(): Violation | null {
    buffer += decoder.end()
    if (buffer) handleLine(buffer)
    buffer = ''
    if (!inspector.state.violation && unparsed.length > 0) {
      let doc: unknown
      try {
        doc = JSON.parse(unparsed.join('\n'))
      } catch {
        doc = undefined // not a multi-line JSON document; lines stay as unparsed diagnostics
      }
      if (doc !== undefined) {
        inspector.inspect(doc)
        unparsed.length = 0
      }
    }
    return inspector.finish()
  }

  return { push, end, state: inspector.state, unparsedLineCount: () => unparsed.length }
}
