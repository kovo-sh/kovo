/**
 * Fail-loud host invariant assertions (`layer: core`): a host seam states a fact its own code guarantees, and a
 * violation is a host bug, never target behaviour.
 *
 *   - test / lab (`NODE_ENV=test` or `KOVO_LAB_ASSERT=1`): throws {@link InvariantViolationError}.
 *   - production: writes one `invariant.violation` JSON line and returns, so unrelated requests keep running.
 *
 * Because production returns, an assertion never replaces a guard: every caller keeps its own fail-closed refusal
 * right after it.
 */
import { defaultRuntimeEnv } from './runtime-env.ts'
import { brandAcrossModuleCopies } from '../js/module-copy-brand.ts'

/** Diagnostic facts of one assertion. Strings are accepted but only ever surface as their length. */
export type InvariantContext = Readonly<Record<string, string | number | boolean | null>>

/**
 * `ctx` with every string masked to its length. Masking is by type, not by pattern: an opaque key, cookie or token has
 * no recognizable shape, so no string value is trusted to be safe.
 */
function redactContext(ctx: InvariantContext): InvariantContext {
  return Object.fromEntries(
    Object.entries(ctx).map(([key, value]) => [
      key,
      typeof value === 'string' ? `[redacted:${value.length} chars]` : value,
    ]),
  )
}

/** A violated host invariant; `ctx` and `message` carry only the redacted context. */
export class InvariantViolationError extends Error {
  static {
    brandAcrossModuleCopies(this, 'InvariantViolationError')
  }

  readonly code: string
  readonly ctx: InvariantContext

  constructor(code: string, ctx: InvariantContext) {
    const redacted = redactContext(ctx)
    super(`host invariant violated: ${code} ${JSON.stringify(redacted)}`)
    this.name = 'InvariantViolationError'
    this.code = code
    this.ctx = redacted
  }
}

/** Assert host invariant `code` (a static dotted literal, never runtime data); see the module doc for both modes. */
export function assertInvariant(cond: boolean, code: string, ctx: InvariantContext): void {
  if (cond) return
  const violation = new InvariantViolationError(code, ctx)
  const { env } = defaultRuntimeEnv()
  if (env.NODE_ENV === 'test' || env.KOVO_LAB_ASSERT === '1') throw violation
  console.warn(JSON.stringify({ event: 'invariant.violation', code, ctx: violation.ctx }))
}
