/**
 * Host-side boolean-pair base inference and baseline parity for `ctx.prove.booleanDiff` canonical arms:
 *   - Base / quote-delimiter inference from the prefix around a canonical `{{boolTrue}}` / `{{boolFalse}}` /
 *     `{{boolTrueSuffix}}` / `{{boolFalseSuffix}}` placeholder (`status'` -> `single_quote`).
 *   - Baseline identity parity that permits `baseline[param] === control[param] | variant[param]` while enforcing
 *     strict identity on origin, method, path, persona, session, capability, and every non-injected parameter.
 * Placeholders are never re-spelled here; only the canonical tokens validated by `prove-arg-schemas.ts` count.
 */
import type { BooleanPairStyle } from '../../kernel/support/boolean-pair.ts'
import {
  parseStandaloneBooleanPredicate,
  stripBooleanPredicateSuffix,
} from '../../proof-kernel/boolean-differential.ts'
import { exactPathnameOf } from '../../proof-receipt.ts'
import { paramMapFromArmArgs } from './verify-prove-handlers-shared.ts'

const TRAILING_SQL_COMMENT_RE = /^\s*(?:--[^\r\n]*|#[^\r\n]*|\/\*[^*]{0,128}\*\/)\s*$/
const TRAILING_WORD_COMB_RE = /\s+(?:AND|OR)$/i
const TRAILING_SYM_COMB_RE = /\s*(?:&&|\|\|)$/

/**
 * Strip a pure trailing SQL comment suffix (`--...`, `#...`, or bounded block comment) from a
 * placeholder suffix after symmetric affix parity has already been verified.
 */
export function stripTrailingSqlComment(rawSuf: string): string {
  return TRAILING_SQL_COMMENT_RE.test(rawSuf) ? '' : rawSuf
}

function peelTrailingSqlCombinator(trimmedEnd: string): {
  readonly peeled: string
  readonly hadCombinator: boolean
} {
  if (TRAILING_WORD_COMB_RE.test(trimmedEnd)) {
    return { peeled: trimmedEnd.replace(TRAILING_WORD_COMB_RE, '').trimEnd(), hadCombinator: true }
  }
  if (TRAILING_SYM_COMB_RE.test(trimmedEnd)) {
    return { peeled: trimmedEnd.replace(TRAILING_SYM_COMB_RE, '').trimEnd(), hadCombinator: true }
  }
  return { peeled: trimmedEnd, hadCombinator: false }
}

/** True when a placeholder prefix ends with a SQL quote delimiter (`'`/`"`) or boolean combinator. */
export function hasTrailingSqlDelimiterOrCombinator(rawPre: string): boolean {
  const trimmed = rawPre.trimEnd()
  if (!trimmed) return false
  return (
    trimmed.endsWith("'") ||
    trimmed.endsWith('"') ||
    peelTrailingSqlCombinator(trimmed).hadCombinator
  )
}

function matchBaseWithQuote(
  candidate: string,
  expectedBase: string,
): { readonly base: string; readonly style: BooleanPairStyle | null } | null {
  if (candidate === expectedBase) return { base: expectedBase, style: null }
  if (!expectedBase.endsWith("'") && candidate === `${expectedBase}'`) {
    return { base: expectedBase, style: 'single_quote' }
  }
  if (!expectedBase.endsWith('"') && candidate === `${expectedBase}"`) {
    return { base: expectedBase, style: 'double_quote' }
  }
  return null
}

/**
 * Match a placeholder prefix against an expected base value, tolerating trailing whitespace, an
 * optional SQL quote delimiter (`'` -> `single_quote`, `"` -> `double_quote`), and at most one
 * trailing SQL boolean combinator (`AND`/`OR`/`&&`/`||`).
 */
export function inferDelimiterStyle(
  rawPre: string,
  expectedBase: string,
): { readonly base: string; readonly style: BooleanPairStyle | null } | null {
  if (!expectedBase.trim()) return null
  const trimmed = rawPre.trimEnd()
  const direct = matchBaseWithQuote(trimmed, expectedBase)
  if (direct) return direct
  const { peeled, hadCombinator } = peelTrailingSqlCombinator(trimmed)
  return hadCombinator ? matchBaseWithQuote(peeled, expectedBase) : null
}

/**
 * Infer `{ base, style }` from an unanchored placeholder prefix ONLY when it ends with an explicit
 * SQL quote delimiter (`'`/`"`) or a single SQL boolean combinator. Never matches semantic prefixes
 * (e.g. `ns:`) or multi-clause predicate prefixes.
 */
export function inferUnanchoredDelimiterPrefix(
  rawPre: string,
): { readonly base: string; readonly style: BooleanPairStyle | null } | null {
  const trimmed = rawPre.trimEnd()
  if (!trimmed) return null
  const { peeled, hadCombinator } = peelTrailingSqlCombinator(trimmed)
  let base = peeled
  let style: BooleanPairStyle | null = null
  if (peeled.endsWith("'")) {
    base = peeled.slice(0, -1)
    style = 'single_quote'
  } else if (peeled.endsWith('"')) {
    base = peeled.slice(0, -1)
    style = 'double_quote'
  } else if (!hadCombinator) {
    return null
  }
  if (!base.trim()) return null
  if (peelTrailingSqlCombinator(base.trimEnd()).hadCombinator) return null
  if (
    stripBooleanPredicateSuffix(base).predicateTruth !== null ||
    parseStandaloneBooleanPredicate(base) !== null
  ) {
    return null
  }
  return { base, style }
}

/**
 * Verify baseline arm identity parity against control/variant arms: origin, method, path, persona,
 * session, capability, and every parameter OTHER than `differingParam` must match identically.
 * `baselineArgs[differingParam]` may equal `controlArgs[differingParam]` or `variantArgs[differingParam]`.
 */
export function checkBaselineArmIdentityParity(
  defaultOrigin: string | undefined,
  baselineArgs: Record<string, unknown>,
  controlArgs: Record<string, unknown>,
  variantArgs: Record<string, unknown>,
  differingParam: string,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  const baseOrigin = String(baselineArgs.origin ?? defaultOrigin ?? '')
    .trim()
    .toLowerCase()
  const varOrigin = String(variantArgs.origin ?? defaultOrigin ?? '')
    .trim()
    .toLowerCase()
  if (baseOrigin !== varOrigin) {
    return {
      ok: false,
      reason: `origin mismatch (${baseOrigin || 'none'} vs ${varOrigin || 'none'})`,
    }
  }
  if (
    String(baselineArgs.method ?? 'GET').toUpperCase() !==
    String(variantArgs.method ?? 'GET').toUpperCase()
  ) {
    return {
      ok: false,
      reason: `method mismatch (${String(baselineArgs.method)} vs ${String(variantArgs.method)})`,
    }
  }
  const basePath = exactPathnameOf(String(baselineArgs.path ?? '/'))
  const varPath = exactPathnameOf(String(variantArgs.path ?? '/'))
  if (basePath !== varPath) {
    return { ok: false, reason: `path mismatch (${basePath} vs ${varPath})` }
  }
  if ((baselineArgs.persona ?? null) !== (variantArgs.persona ?? null)) {
    return {
      ok: false,
      reason: `persona mismatch (${String(baselineArgs.persona ?? 'anon')} vs ${String(variantArgs.persona ?? 'anon')})`,
    }
  }
  if ((baselineArgs.session ?? null) !== (variantArgs.session ?? null)) {
    return {
      ok: false,
      reason: `session mismatch (${String(baselineArgs.session ?? 'none')} vs ${String(variantArgs.session ?? 'none')})`,
    }
  }
  if (
    JSON.stringify(baselineArgs.capability ?? null) !==
    JSON.stringify(variantArgs.capability ?? null)
  ) {
    return { ok: false, reason: 'capability set mismatch across baseline and variant arms' }
  }
  const baseParams = paramMapFromArmArgs(baselineArgs)
  const ctlParams = paramMapFromArmArgs(controlArgs)
  const varParams = paramMapFromArmArgs(variantArgs)
  const allKeys = [
    ...new Set([...Object.keys(baseParams), ...Object.keys(ctlParams), ...Object.keys(varParams)]),
  ].sort()
  const mismatched = allKeys.filter(
    k => k !== differingParam && (baseParams[k] !== varParams[k] || baseParams[k] !== ctlParams[k]),
  )
  if (mismatched.length > 0) {
    return {
      ok: false,
      reason: `baseline differs on non-injected parameter(s): ${mismatched.join(', ')}`,
    }
  }
  return { ok: true }
}
