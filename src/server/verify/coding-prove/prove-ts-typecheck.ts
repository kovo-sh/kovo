/**
 * The `type_error` facts of a script-text preflight refusal (`layer: verify`; SDK v2 hop 1c): the static check of
 * `prove-script-preflight.ts` (the V8 compile, then the `kovo.d.ts` SDK-surface `tsc` pass `prove-ts-preflight.ts` runs
 * off-thread) refuses a never-runnable script BEFORE Round 1 with zero requests sent; this module turns that refusal's
 * `ProveDiagnostic` into the worker-facing shape:
 *   - `at`: `script:<line>:<col>` of the refused token (1-based, the script as written: annotation erasure keeps
 *     lines and columns, `stripRoundScriptTypes`);
 *   - `codeFrame`: a flat string array (`<line> | <source>` then `<pad> | <spaces>^^^^`), the caret run as wide as
 *     the TypeScript scanner's token at that column, so the frame stays aligned without `\n` escaping in pretty JSON;
 *   - `headline` (the plain-English observation) and `next` (the fix lines).
 * Privacy boundary: the source line passes the same `diagTextSanitizerOf` the round's `errorSource` does; when the
 * sanitizer rewrites the line (a redaction or a clip), the caret's column no longer maps onto it, so the frame
 * carries the sanitized line WITHOUT a caret (fail closed: never a caret under the wrong token).
 */
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'
import type {
  ProofScriptOutcome,
  ProofScriptTypeError,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveDiagnostic } from './prove-rejection-diagnostics.ts'
import type { ProvePreflightRejection } from './prove-script-preflight.ts'
import { diagTextSanitizerOf } from './unsat-diagnostic-ir.ts'

/** A 1-based script position (line and column of the script as the worker wrote it). */
export interface ScriptPoint {
  readonly line: number
  readonly column: number
}

/** Width of the token starting at 0-based `offset` of `line` (the TypeScript scanner's token; at least one column). */
function tokenWidthAt(line: string, offset: number): number {
  const ts = compiler()
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, line)
  scanner.resetTokenState(offset)
  const kind = scanner.scan()
  if (kind === ts.SyntaxKind.EndOfFileToken || scanner.getTokenStart() !== offset) return 1
  return Math.max(1, scanner.getTokenEnd() - offset)
}

/** Caret padding that copies each tab of the prefix (a tab-indented line stays aligned in any viewer). */
const caretPadOf = (prefix: string): string =>
  Array.from(prefix, ch => (ch === '\t' ? '\t' : ' ')).join('')

/**
 * The aligned code frame of `at` in `script`: the gutter-numbered source line, then the caret line (omitted when the
 * column falls past the line end or the sanitizer rewrote the line). `[]` when `at.line` is not a script line.
 */
export function scriptCodeFrameOf(
  script: string,
  at: ScriptPoint,
  sanitize: (raw: string) => string,
): readonly string[] {
  const raw = script.split('\n')[at.line - 1]
  if (raw === undefined) return []
  const shown = sanitize(raw)
  const gutter = String(at.line)
  const blank = ' '.repeat(gutter.length)
  const frame = [`${gutter} | ${shown}`]
  const offset = at.column - 1
  if (shown !== raw || offset < 0 || offset >= raw.length) return frame
  const caret = '^'.repeat(tokenWidthAt(raw, offset))
  frame.push(`${blank} | ${caretPadOf(raw.slice(0, offset))}${caret}`)
  return frame
}

/** `script:<line>:<col>` (the `--> script:<line>:<col>` anchor the round's caret diagnostic uses). */
export const scriptAtOf = (at: ScriptPoint): string => `script:${at.line}:${at.column}`

/**
 * The script-fault facts of a pre-flight refusal: `errorClass` / `errorLine` (the same fields a mid-round script error
 * carries) plus the `type_error` facts (through the privacy boundary; no round scrubs: nothing was minted yet) when the
 * diagnostic names an exact line AND column. Call-shape refusals (oracle / args) carry none.
 */
export function preflightScriptFactsOf(
  script: string,
  { kind, diagnostic: d }: ProvePreflightRejection,
  onCounter: ((name: string) => void) | undefined,
): Pick<ProofScriptOutcome, 'errorClass' | 'errorLine' | 'typeError'> {
  if (kind === 'call_shape') return {}
  if (d.errorLine === undefined) return { errorClass: 'script_error' }
  const at = d.errorColumn === undefined ? null : { line: d.errorLine, column: d.errorColumn }
  if (at === null) return { errorClass: 'script_error', errorLine: d.errorLine }
  const sanitize = diagTextSanitizerOf([], onCounter).text
  return {
    errorClass: 'script_error',
    errorLine: d.errorLine,
    typeError: typeErrorOf(script, d, at, sanitize),
  }
}

function typeErrorOf(
  script: string,
  d: ProveDiagnostic,
  at: ScriptPoint,
  sanitize: (raw: string) => string,
): ProofScriptTypeError {
  return {
    at: scriptAtOf(at),
    headline: sanitize(d.observed),
    codeFrame: scriptCodeFrameOf(script, at, sanitize),
    next: d.fix.map(sanitize),
  }
}
