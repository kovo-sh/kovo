/**
 * TypeScript annotation erasure of a wrapped round script (`layer: verify`), shared by the sandbox compile seam
 * (`compileProveScript`) and the preflight parse (`roundScriptSourceOf`) so both read the SAME text. Node's
 * `stripTypeScriptTypes(..., { mode: 'strip' })` replaces every annotation with whitespace, so lines and columns of
 * the stripped text match the script as written (diagnostics stay `script:line:col` exact). It runs on the WRAPPED
 * text (the async IIFE), where the script's top-level `return` / `await` are legal. Text that is not erasable
 * TypeScript (a JS syntax error, an `enum`, a `<T>x` assertion) is handed to V8 unchanged, so V8's own
 * `SyntaxError` (with its line / caret) stays the compile authority.
 */
import { stripTypeScriptTypes } from 'node:module'

/** Wrapper lines that precede the script's first line (`(async () => {` / `(async () => (`). */
export const PROVE_SCRIPT_LINE_OFFSET = 1

/** Node's codes for text the type stripper cannot erase (invalid or non-erasable TypeScript syntax). */
type NotErasableCode = 'ERR_INVALID_TYPESCRIPT_SYNTAX' | 'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX'
const NOT_ERASABLE_CODES: ReadonlySet<string> = new Set<NotErasableCode>([
  'ERR_INVALID_TYPESCRIPT_SYNTAX',
  'ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX',
])

const errorCodeOf = (err: unknown): unknown =>
  err !== null && typeof err === 'object' ? Reflect.get(err, 'code') : undefined

/** The last erasure (one entry): the preflight and both rounds of a proof compile the same text. */
let last: { readonly wrapped: string; readonly erased: string } | null = null

/** `wrapped` with its TypeScript annotations erased line / column-preservingly (unchanged when not erasable). */
export function stripRoundScriptTypes(wrapped: string): string {
  if (last?.wrapped !== wrapped) last = { wrapped, erased: eraseTypes(wrapped) }
  return last.erased
}

function eraseTypes(wrapped: string): string {
  try {
    return stripTypeScriptTypes(wrapped, { mode: 'strip' })
  } catch (err) {
    const code = errorCodeOf(err)
    if (typeof code === 'string' && NOT_ERASABLE_CODES.has(code)) return wrapped
    throw err
  }
}

/** The one expression of an explore one-liner, without its closing `;` (leading lines kept, so error lines stay true). */
export function expressionSourceOf(script: string): string {
  const text = script.trimEnd()
  return text.endsWith(';') ? text.slice(0, -1) : text
}
