/**
 * Buffered sandbox `console` for `CodingProveHost` rounds (`layer: verify`).
 *
 * `console.log/info/warn/error` format their arguments into the round's bounded line buffer; nothing is ever written
 * to the host's stdout / stderr. There is deliberately NO pattern-based redaction here: values a script can print
 * are values it already received, and every response it receives was projected through broker custody (exact-value
 * scrubbing of Kovo's own injected persona credentials) and the host's mint scrub. Target-returned tokens (CSRF,
 * JWTs, reset tokens, signed URLs) therefore stay readable. The only transform is the host's exact-value mint scrub
 * plus the byte bounds in `PROVE_SCRIPT_IO_BUDGETS` (clips and drops are counted and marked).
 */
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

export type ProveConsoleLevel = 'log' | 'info' | 'warn' | 'error'

type Counter = ((name: string, delta?: number) => void) | undefined

/** JSON projection of one (possibly cross-realm) script value; never throws, never runs host-realm callbacks. */
export function formatProveValue(value: unknown): string {
  if (typeof value === 'string') return value
  if (value === undefined) return 'undefined'
  if (typeof value === 'bigint') return `${value}n`
  if (typeof value === 'function') return '[function]'
  if (typeof value === 'symbol') return '[symbol]'
  if (value === null || typeof value !== 'object') return String(value)
  try {
    const rec = value as { name?: unknown; message?: unknown }
    if (typeof rec.message === 'string' && typeof rec.name === 'string') {
      return `${rec.name}: ${rec.message}`
    }
    const seen = new WeakSet<object>()
    const text = JSON.stringify(value, (_key, v: unknown) => {
      if (typeof v === 'bigint') return `${v}n`
      if (v !== null && typeof v === 'object') {
        if (seen.has(v)) return '[circular]'
        seen.add(v)
      }
      return v
    })
    return text ?? String(value)
  } catch {
    return '[unformattable value]'
  }
}

/** One round's bounded `console.*` capture (deterministically discarded with the round's state). */
export class ProveConsoleBuffer {
  private readonly lines: string[] = []
  private usedBytes = 0
  private droppedLines = 0
  private readonly scrub: (text: string) => string
  private readonly onCounter: Counter

  constructor(scrub: (text: string) => string, onCounter?: Counter) {
    this.scrub = scrub
    this.onCounter = onCounter
  }

  append(level: ProveConsoleLevel, args: readonly unknown[]): void {
    const B = PROVE_SCRIPT_IO_BUDGETS
    const prefix = level === 'log' ? '' : `[${level}] `
    const raw = `${prefix}${this.scrub(args.map(formatProveValue).join(' '))}`
    const clipped = clipUtf8(raw, B.consoleLineBytes)
    if (clipped.clippedBytes > 0) this.onCounter?.('coding_prove.console_line_clipped')
    const line =
      clipped.clippedBytes > 0 ? `${clipped.text}… [+${clipped.clippedBytes} bytes]` : clipped.text
    const size = Buffer.byteLength(line, 'utf8') + 1
    if (this.usedBytes + size > B.consoleBytes) {
      this.droppedLines += 1
      this.onCounter?.('coding_prove.console_line_dropped')
      return
    }
    this.usedBytes += size
    this.lines.push(line)
  }

  /** Captured lines, plus a trailing marker when the byte budget dropped any. */
  snapshot(): readonly string[] {
    if (this.droppedLines === 0) return [...this.lines]
    return [...this.lines, `… ${this.droppedLines} console line(s) dropped (console byte budget)`]
  }

  get size(): number {
    return this.lines.length + this.droppedLines
  }
}

/** The frozen sandbox `console` object bound to one round's buffer. */
export function buildProveConsole(buffer: ProveConsoleBuffer): object {
  const at =
    (level: ProveConsoleLevel) =>
    (...args: unknown[]): void =>
      buffer.append(level, args)
  return Object.freeze({ log: at('log'), info: at('info'), warn: at('warn'), error: at('error') })
}

/** Append a round's console lines to a non-confirmed verdict hint (same channel as `kovo.note`). */
export function withProveConsole(
  hint: string | undefined,
  label: string,
  lines: readonly string[],
): string | undefined {
  if (lines.length === 0) return hint
  return [hint, `console (${label}): ${lines.join(' ⏎ ')}`].filter(Boolean).join(' | ')
}
