/**
 * C96 M2: synchronous V8 call-site attribution of `kovo.*` exchanges (`layer: verify`, presentation only — never a
 * kernel input). At a `kovo.*` membrane entry, BEFORE the call gate queues any async work, the host stamps a local
 * holder with `Error.captureStackTrace(holder, entry)`: V8 records the structured frames eagerly (a few microseconds)
 * and formats them only when the holder's `stack` is first read, which happens solely when a rejection renders. The
 * global `Error.prepareStackTrace` / `Error.stackTraceLimit` are never touched.
 *
 * The capture is keyed by the host-recorded exchange object (a `WeakMap`, so it is collected with the round's
 * exchanges: no per-run map to dispose). An exchange no `kovo.*` entry stamped was recorded by a host path
 * (an auto anonymous control, a matrix row, a brokered handshake): {@link scriptFrameOf} answers `unstamped`.
 */
import { PROVE_SCRIPT_LINE_OFFSET } from './prove-round-source.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** One deferred stack capture: the holder V8 stamped and the script file the round compiled. */
export interface ScriptCallCapture {
  readonly holder: { readonly stack?: string }
  readonly filename: string
  readonly callee: string
}

/** The script frame of a stamped exchange, resolved lazily from its capture. */
export type ScriptFrame =
  | { readonly kind: 'script_call'; readonly line: number; readonly col: number }
  | { readonly kind: 'unattributed_frame'; readonly callee: string }
  | { readonly kind: 'unstamped' }

/**
 * The script file name a round compiles its proof / explore script under (`prove-host.ts` proof rounds,
 * `prove-explore.ts` explore rounds). A drifted proof-round name stops spans resolving, which the live-host case of
 * `tests/unsat-callsite-attribution.test.ts` catches; explore rounds never render rejection diagnostics.
 */
export function proveScriptFilenameOf(round: 0 | 1 | 2): string {
  return round === 0 ? 'kovo-explore.js' : `kovo-prove-r${round}.js`
}

/** Capture the caller frames of `entry` synchronously (formatting deferred until a render reads them). */
export function captureScriptCall(
  entry: (...args: never[]) => unknown,
  filename: string,
  callee: string,
): ScriptCallCapture {
  const holder: { stack?: string } = {}
  Error.captureStackTrace(holder, entry)
  return { holder, filename, callee }
}

const CAPTURES = new WeakMap<object, ScriptCallCapture>()

/** Stamp the capture of the `kovo.*` call that recorded `exchange` (first stamp wins). */
export function stampScriptCall(exchange: RecordedProveExchange, capture: ScriptCallCapture): void {
  if (!CAPTURES.has(exchange)) CAPTURES.set(exchange, capture)
}

/** A slot re-tagged copy of a recorded exchange (`kovo.bind` / `kovo.diff`) keeps its script call site. */
export function carryScriptCall(from: object, to: object): void {
  const capture = CAPTURES.get(from)
  if (capture !== undefined) CAPTURES.set(to, capture)
}

/** `<filename>:<line>:<col>` of the first frame inside `filename` (offset-adjusted to the author's script lines). */
function frameOfStack(stack: string, filename: string): { line: number; col: number } | null {
  const needle = `${filename}:`
  for (const frame of stack.split('\n')) {
    const at = frame.indexOf(needle)
    if (at === -1) continue
    const [lineText, colText] = frame.substring(at + needle.length).split(':')
    const line = Number.parseInt(lineText ?? '', 10) - PROVE_SCRIPT_LINE_OFFSET
    const col = Number.parseInt(colText ?? '', 10)
    if (Number.isInteger(line) && line >= 1 && Number.isInteger(col) && col >= 1)
      return { line, col }
  }
  return null
}

/**
 * The script frame of `exchange` (any host-recorded exchange object: a proof round's `RecordedProveExchange` or an
 * explore round's recorded exchange): its `kovo.*` call site, a stamped call with no script frame, or unstamped.
 */
export function scriptFrameOf(exchange: object): ScriptFrame {
  const capture = CAPTURES.get(exchange)
  if (capture === undefined) return { kind: 'unstamped' }
  const stack = capture.holder.stack
  const at = typeof stack === 'string' ? frameOfStack(stack, capture.filename) : null
  return at === null
    ? { kind: 'unattributed_frame', callee: capture.callee }
    : { kind: 'script_call', ...at }
}
