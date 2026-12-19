/**
 * The privacy boundary and script position of a rejected `kovo-run --prove` round (`layer: verify`, presentation only:
 * it reads the settled rejection and never feeds a verdict back — `decision_before_render === decision_after_render`).
 *
 * Privacy boundary: every target- or script-derived string the verdict renders is a {@link SanitizedDiagText}, whose
 * ONE constructor ({@link diagTextSanitizerOf}) runs `exact-mint scrub -> token-charset mask -> redact() -> registered
 * console line clip`, recording each clip in an explicit {@link TruncationState} (and the
 * `coding_prove.diagnostics_line_clipped` counter). Script source lines go through the same boundary.
 *
 * Script position ({@link rejectionSpanOf}): the thrown line, else the probe's `kovo.*` call site, else the last script
 * call site, read off the round's V8 call-site stamps; the verdict's code frame puts its caret there.
 */
import type { ProveUnsatDiagnosticWire } from '../../core/ports/kovo-scan-runtime.ts'
import { redact } from '../../redact.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isDigitCode, isUrlTokenCode } from './prove-rejection-trace.ts'
import { scriptFrameOf } from './unsat-callsite-table.ts'

declare const SANITIZED_DIAG_TEXT: unique symbol
/** Diagnostic text that crossed the single privacy boundary (never constructed by a cast elsewhere). */
export type SanitizedDiagText = string & { readonly [SANITIZED_DIAG_TEXT]: true }

/** The registered ceiling a diagnostic leaf is clipped to. */
const DIAG_LEAF_CEILING = 'PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes'

/** Whether the boundary clipped any leaf of one diagnostic (bytes = clipped total). */
export type TruncationState =
  | { readonly kind: 'whole' }
  | { readonly kind: 'clipped'; readonly ceiling: typeof DIAG_LEAF_CEILING; readonly bytes: number }

/**
 * A run of base64url / hex token characters this long that mixes digits and letters reads as an opaque credential
 * (SHA-1 hex and longer); UUIDs (36) and ordinary identifiers stay readable. Representation width, not a count cap.
 */
const OPAQUE_TOKEN_BYTES = 40

/** Mask every maximal token-charset run of {@link OPAQUE_TOKEN_BYTES}+ mixing digits and letters. */
function maskOpaqueTokens(text: string): string {
  let out = ''
  let i = 0
  while (i < text.length) {
    if (!isUrlTokenCode(text.charCodeAt(i))) {
      out += text[i]
      i += 1
      continue
    }
    let end = i
    let digits = false
    let letters = false
    while (end < text.length && isUrlTokenCode(text.charCodeAt(end))) {
      const c = text.charCodeAt(end)
      if (isDigitCode(c)) digits = true
      else if (c !== 45 && c !== 95) letters = true
      end += 1
    }
    const run = text.slice(i, end)
    out += run.length >= OPAQUE_TOKEN_BYTES && digits && letters ? `‹opaque ${run.length}B›` : run
    i = end
  }
  return out
}

/** The privacy boundary bound to one rejected round: `text()` is the only `SanitizedDiagText` constructor. */
export interface DiagTextSanitizer {
  readonly text: (raw: string) => SanitizedDiagText
  readonly truncation: () => TruncationState
}

export function diagTextSanitizerOf(
  scrubs: readonly ((text: string) => string)[],
  onCounter: ((name: string) => void) | undefined,
): DiagTextSanitizer {
  let clipped = 0
  return {
    text: raw => {
      const masked = redact(maskOpaqueTokens(scrubs.reduce((t, scrub) => scrub(t), raw)))
      const c = clipUtf8(masked, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
      if (c.clippedBytes === 0) return c.text as SanitizedDiagText
      clipped += c.clippedBytes
      onCounter?.('coding_prove.diagnostics_line_clipped')
      return `${c.text}… [+${c.clippedBytes} bytes]` as SanitizedDiagText
    },
    truncation: () =>
      clipped === 0
        ? { kind: 'whole' }
        : { kind: 'clipped', ceiling: DIAG_LEAF_CEILING, bytes: clipped },
  }
}

/** The settled rejection facts a script position is read from (all host-attested; never re-parsed from `hint`). */
export interface RejectionSpanInput {
  readonly script: string
  readonly errorLine: number | undefined
  readonly exchanges: readonly RecordedProveExchange[]
  readonly probe: RecordedProveExchange | undefined
  readonly sanitizer: DiagTextSanitizer
}

/**
 * The script position of a rejection: the thrown line (no column), else the probe's `kovo.*` call site, else the last
 * script call site (`null`: none). The column is dropped when the privacy boundary rewrote that script line (a
 * redaction or a clip): it no longer indexes the line as written, so no caret lands under the wrong token.
 */
export function rejectionSpanOf(input: RejectionSpanInput): ProveUnsatDiagnosticWire['span'] {
  if (input.errorLine !== undefined) return { line: input.errorLine, col: null }
  const sites = input.exchanges.map(ex => scriptFrameOf(ex))
  const probeAt = input.probe === undefined ? -1 : input.exchanges.indexOf(input.probe)
  const probeSite = sites[probeAt]
  const site =
    probeSite?.kind === 'script_call' ? probeSite : sites.findLast(f => f.kind === 'script_call')
  if (site === undefined || site.kind !== 'script_call') return null
  const raw = input.script.split('\n')[site.line - 1] ?? ''
  return { line: site.line, col: input.sanitizer.text(raw) === raw ? site.col : null }
}
