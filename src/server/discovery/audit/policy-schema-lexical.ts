/**
 * Shared lexical grammar for schema role premises (`policy-schema-premises.ts`, `policy-sdl-premises.ts`): character-level
 * scanners (no source-text regexes), the GraphQL operation-key formatter, the injected role vocabulary, and annotation values.
 */
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'

// ---- lexical character classes (scanners below are character-level; no source-text regexes) -------------------------

/** ASCII `[A-Za-z0-9_]` (`\w`); false past the end of a string (`NaN`). */
export const isWordCode = (c: number): boolean =>
  c === 0x5f || (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
export const isLetterCode = (c: number): boolean =>
  (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
/** ECMAScript WhiteSpace / LineTerminator (exactly the set `String.prototype.trim` strips). */
export const isSpaceChar = (ch: string | undefined): boolean => !!ch && ch.trim() === ''
/** `[A-Za-z_]\w*`. */
export const isIdentifier = (s: string): boolean =>
  s.length > 0 &&
  !(s.charCodeAt(0) >= 0x30 && s.charCodeAt(0) <= 0x39) &&
  [...s].every(ch => isWordCode(ch.charCodeAt(0)))
/** Split on separator characters, dropping empty pieces. */
export function splitOn(s: string, isSep: (ch: string) => boolean): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of s) {
    if (!isSep(ch)) {
      cur += ch
    } else if (cur) {
      out.push(cur)
      cur = ''
    }
  }
  return cur ? [...out, cur] : out
}

/**
 * `POST /graphql#gql:<kind>:<field>`: shared by resolver decorators and SDL fields. The transport path is the universal GraphQL
 * default, never inferred from file names; the host matcher binds the `#gql:` operation id on any GraphQL transport endpoint.
 */
export const gqlOperationHint = (kind: string, field: string): CanonicalOperationKey =>
  mintOperationKey({
    method: 'POST',
    endpoint: '/graphql',
    opId: `gql:${kind.toLowerCase()}:${field}`,
  })

/** Role vocabulary injected by the extractor (`rankRoles` orders most privileged first). */
export interface SchemaRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly rolesInName: (name: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
  readonly rankRoles: (roles: readonly string[]) => string[]
}
export interface SchemaRolePremise {
  readonly kind: 'schema_role_annotation'
  readonly resource: string
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
}

const isValueRunChar = (v: string, i: number): boolean =>
  isWordCode(v.charCodeAt(i)) || v[i] === '.' || v[i] === '-'
/**
 * Value tokens of an annotation value (`Role.ADMIN` -> `ADMIN`, `super-admin` -> `super`, `admin`): a `name:` key (a colon
 * not opening `::` or a `scope:write` pair) is dropped. A literal (`true`, `null`) stays a non-role token, so it fails closed.
 */
export function valueTokens(v: string): string[] {
  const out: string[] = []
  for (let i = 0; i < v.length;) {
    if (!isValueRunChar(v, i)) {
      i += 1
      continue
    }
    let end = i
    while (end < v.length && isValueRunChar(v, end)) end += 1
    let k = end
    while (isSpaceChar(v[k])) k += 1
    const isKey = v[k] === ':' && v[k + 1] !== ':' && !isWordCode(v.charCodeAt(k + 1))
    if (!isKey) {
      for (const piece of v.slice(i, end).split('-')) {
        const t = piece.split('.').pop() ?? ''
        if (t) out.push(t)
      }
    }
    i = end
  }
  return out
}

/**
 * The least-privileged role an annotation admits, when EVERY admitted value is a privileged role (`[ADMIN, OWNER]` -> admin);
 * `[ADMIN, USER]` (a non-privileged alternative) and value-less annotations yield nothing.
 */
export function annotationRole(values: readonly string[], t: SchemaRoleTools): string | undefined {
  const roles = values.map(v => t.privRoles(t.rolesInArgs(v))[0])
  if (!roles.length || roles.some(r => !r)) return undefined
  return t.rankRoles(roles as string[]).pop()
}
export const lineOfOffset = (text: string, at: number): number =>
  text.slice(0, at).split('\n').length
