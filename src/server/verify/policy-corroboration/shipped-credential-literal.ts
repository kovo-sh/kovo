/**
 * Whether the value a probe was let in by is a literal of the production source a reviewer cited: a quoted string, or a
 * whole value of a configuration file. The reviewer says what the code means; the host alone says that the bytes are
 * there. Neutral: it imports no tier file.
 *
 * A capsule keeps most credentials as an equality-preserving seal (`kis-fingerprint.ts`), so each literal of the cited
 * lines is sealed the same way and the two seals are compared: equal seals are equal bytes.
 */
import { extname } from 'node:path'
import { isNonProductionPath } from '../../core/fs/non-production-path.ts'
import { fingerprintOf, sealCredential } from '../replay/kis-fingerprint.ts'
import type { SpanVerification } from './span-attestor.ts'
import type { GatedCredential, SourceReviewFacts } from './verdict-facts-shared.ts'

/** The seals a capsule may show `value` as. Sealing a seal returns it, so a sealed and a plain value compare alike. */
export const credentialSpellingsOf = (value: string): readonly string[] => [
  ...new Set([sealCredential(value, fingerprintOf), fingerprintOf(value)]),
]

const isQuote = (c: string): boolean => c === '"' || c === "'" || c === '`'

/**
 * The quoted string literals of `line`, without their quotes. One with an escape in it does not stand in the source byte
 * for byte, so it is left out, and so is one the line does not close.
 */
function literalsOf(line: string): readonly string[] {
  const out: string[] = []
  let open: { readonly quote: string; readonly start: number } | null = null
  let hasEscape = false
  for (let at = 0; at < line.length; at++) {
    const c = line[at]!
    if (open === null) {
      if (isQuote(c)) {
        open = { quote: c, start: at + 1 }
        hasEscape = false
      }
    } else if (c === '\\') {
      hasEscape = true
      at++
    } else if (c === open.quote) {
      if (!hasEscape && at > open.start) out.push(line.slice(open.start, at))
      open = null
    }
  }
  return out
}

/** How a configuration file spells an unquoted value: after `name: ` (YAML), or after `name=` (env, INI, properties). */
type ConfigSyntax = 'yaml' | 'properties' | 'assignment'

// @syntactic-regex: wire-grammar IANA media-type file extensions of YAML (RFC 9512) and of `name=value` files — never authz / role / tenancy vocabulary
const CONFIG_SYNTAX: ReadonlyMap<string, ConfigSyntax> = new Map([
  ['.yaml', 'yaml'],
  ['.yml', 'yaml'],
  ['.properties', 'properties'],
  ['.env', 'assignment'],
  ['.ini', 'assignment'],
  ['.cfg', 'assignment'],
  ['.conf', 'assignment'],
])

/**
 * The syntax of the file at `path`; `null`: a format whose strings are quoted, so an unquoted word is no literal. A dotfile
 * `.env` never gets here: the path jail refuses a citation of one (`isSecretWorkspacePath`).
 */
const configSyntaxOf = (path: string): ConfigSyntax | null =>
  CONFIG_SYNTAX.get(extname(path).toLowerCase()) ?? null

const offsetPast = (text: string, separator: string): number => {
  const at = text.indexOf(separator)
  return at < 0 ? Infinity : at + separator.length
}

/** The text after the separator of a `name: value` or `name=value` line (`''`: it has none). */
function assignedTextOf(line: string, syntax: ConfigSyntax): string {
  const text = line.trim()
  // INI and properties comments; a `#` one never reaches here unless it stands right after the value.
  if (text === '' || '#;!'.includes(text[0]!)) return ''
  const assigned = offsetPast(text, '=')
  const starts = {
    // `- NAME=value` is a list entry that holds an assignment.
    yaml: () => (offsetPast(text, ': ') < Infinity ? offsetPast(text, ': ') : assigned),
    properties: () => Math.min(assigned, offsetPast(text, ':')),
    assignment: () => assigned,
  } satisfies Record<ConfigSyntax, () => number>
  return text.slice(starts[syntax]()).trim()
}

/** The scalars of YAML that are no string, and the characters that open a node that is no plain scalar. */
// @syntactic-regex: wire-grammar RFC 9512 (YAML core schema) null and boolean scalars — never a word list
const YAML_NON_STRINGS: ReadonlySet<string> = new Set(['true', 'false', 'null', '~'])
const YAML_INDICATORS = '|>&*!%@[]{}'

/** What `${NAME:default}`, `${NAME:-default}` or `${NAME:=default}` falls back to (`[]`: `text` is no such reference). */
function fallbacksOf(text: string): readonly string[] {
  if (!text.startsWith('${') || !text.endsWith('}')) return []
  const inner = text.slice(2, -1)
  const at = inner.indexOf(':')
  if (at < 0 || inner.includes('${')) return []
  const fallback = inner.slice(at + 1)
  // A shell operator, or the first character of the value: the format of the file does not say which.
  return '-='.includes(fallback[0] ?? ' ') ? [fallback, fallback.slice(1)] : [fallback]
}

/** The whole unquoted value a configuration line assigns, or the default of the reference it assigns. */
function configScalarsOf(line: string, syntax: ConfigSyntax): readonly string[] {
  const text = assignedTextOf(line, syntax)
  if (text === '') return []
  if (isQuote(text[0]!)) return literalsOf(text).flatMap(fallbacksOf)
  const scalar = text.replaceAll('\t', ' ').split(' #')[0]!.trimEnd()
  if (scalar.startsWith('${')) return fallbacksOf(scalar).filter(v => v !== '')
  if (YAML_NON_STRINGS.has(scalar.toLowerCase())) return []
  return syntax === 'yaml' && YAML_INDICATORS.includes(scalar[0]!) ? [] : [scalar]
}

/** Every literal the cited text of the file at `path` holds. */
function shippedLiteralsOf(path: string, text: string): readonly string[] {
  const syntax = configSyntaxOf(path)
  return text
    .split('\n')
    .flatMap(line => [
      ...literalsOf(line),
      ...(syntax === null ? [] : configScalarsOf(line, syntax)),
    ])
}

/** Why a conviction on a shipped credential does not stand (`null`: it does, or it rests on another basis). */
export function shippedCredentialGapOf(
  { restrictionBasis }: Pick<SourceReviewFacts, 'restrictionBasis'>,
  checks: readonly SpanVerification[],
  credential: GatedCredential,
): string | null {
  if (restrictionBasis !== 'shipped_source_credential') return null
  if (credential === 'none') return 'the wire shows no value that the operation checks'
  const production = checks.flatMap(c =>
    c.kind === 'verified' && !isNonProductionPath(c.span.path)
      ? [{ path: c.span.path, text: c.executableText }]
      : [],
  )
  if (production.length === 0) return 'no cited span is production source'
  const presented = new Set(credential.spellings)
  const isShipped = production
    .flatMap(({ path, text }) => shippedLiteralsOf(path, text))
    .some(literal => credentialSpellingsOf(literal).some(v => presented.has(v)))
  return isShipped ? null : 'the value the probe presented is no literal of the cited lines'
}
