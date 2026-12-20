/**
 * GraphQL SDL `schema_role_annotation` premises (`@auth(requires: ADMIN)`, `@hasRole(role: OWNER)`) for
 * `policy-schema-premises.ts`: a GraphQL SDL tokenizer, directive parser, and root-type field walk over SDL documents, TS / JS
 * template literals, and SDL embedded in other host languages' strings. Role vocabulary is injected (`SchemaRoleTools`).
 */
import ts from 'typescript-v6'
import { type SchemaFile } from './openapi-yaml-reader.ts'
import {
  annotationRole,
  gqlOperationHint,
  isLetterCode,
  isSpaceChar,
  isWordCode,
  lineOfOffset,
  splitOn,
  valueTokens,
  type SchemaRolePremise,
  type SchemaRoleTools,
} from './policy-schema-lexical.ts'

// whitespace, commas and `#` comments are ignored tokens.
interface SdlToken {
  readonly kind: 'name' | 'string' | 'number' | 'punct'
  readonly start: number
  readonly end: number
  /** Name / number lexeme, string contents, or the punctuator. */
  readonly value: string
}
const isNameStartCode = (c: number): boolean => c === 0x5f || isLetterCode(c)
/** Next significant token at or after `at`; `null` at end of text or on an unterminated string / trailing comment. */
function sdlTokenAt(text: string, at: number): SdlToken | null {
  let i = at
  for (; i < text.length; i += 1) {
    if (text[i] === '#') {
      const nl = text.indexOf('\n', i)
      if (nl < 0) return null
      i = nl
    } else if (text[i] !== ',' && !isSpaceChar(text[i])) break
  }
  if (i >= text.length) return null
  if (text.startsWith('"""', i)) {
    const end = text.indexOf('"""', i + 3)
    return end < 0
      ? null
      : { kind: 'string', start: i, end: end + 3, value: text.slice(i + 3, end) }
  }
  if (text[i] === '"') {
    for (let k = i + 1; k < text.length && text[k] !== '\n'; k += 1) {
      if (text[k] === '\\') k += 1
      else if (text[k] === '"')
        return { kind: 'string', start: i, end: k + 1, value: text.slice(i + 1, k) }
    }
    return null
  }
  const c = text.charCodeAt(i)
  if (isNameStartCode(c)) {
    let end = i + 1
    while (
      isWordCode(text.charCodeAt(end)) ||
      (text[end] === '.' && isNameStartCode(text.charCodeAt(end + 1)))
    )
      end += 1
    return { kind: 'name', start: i, end, value: text.slice(i, end) }
  }
  if (text[i] === '-' || isWordCode(c)) {
    let end = i + 1
    while (isWordCode(text.charCodeAt(end)) || text[end] === '.') end += 1
    return { kind: 'number', start: i, end, value: text.slice(i, end) }
  }
  return { kind: 'punct', start: i, end: i + 1, value: text[i]! }
}
/** Tokens of `text[from, to)`. */
function sdlTokens(text: string, from: number, to: number): SdlToken[] {
  const out: SdlToken[] = []
  for (let t = sdlTokenAt(text, from); t && t.end <= to; t = sdlTokenAt(text, t.end)) out.push(t)
  return out
}
const isPunct = (t: SdlToken | undefined, p: string): boolean =>
  t?.kind === 'punct' && t.value === p
/** Index of the token closing the bracket opened at `toks[open]` (`(`/`[`/`{`, all kinds nested), or -1. */
function closeTokenOf(toks: readonly SdlToken[], open: number): number {
  for (let k = open, depth = 0; k < toks.length; k += 1) {
    const t = toks[k]!
    if (t.kind !== 'punct') continue
    if ('([{'.includes(t.value)) depth += 1
    else if (')]}'.includes(t.value) && (depth -= 1) === 0) return k
  }
  return -1
}

/** A directive input value: a scalar lexeme (enum, string contents, number, `$var`), a list, or an input object. */
type SdlValue =
  | { readonly kind: 'scalar'; readonly text: string }
  | { readonly kind: 'list'; readonly items: readonly SdlValue[] }
  | { readonly kind: 'object'; readonly fields: readonly SdlArg[] }
interface SdlArg {
  readonly name: string
  readonly value: SdlValue
}
/** `[value, next index]` of the input value at `toks[k]` (bounded by `end`), or `null` when malformed. */
function sdlValueAt(toks: readonly SdlToken[], k: number, end: number): [SdlValue, number] | null {
  const t = toks[k]
  if (!t || k >= end) return null
  if (t.kind !== 'punct') return [{ kind: 'scalar', text: t.value }, k + 1]
  if (t.value === '$' && toks[k + 1]?.kind === 'name' && k + 1 < end)
    return [{ kind: 'scalar', text: `$${toks[k + 1]!.value}` }, k + 2]
  if (t.value === '[') {
    const items: SdlValue[] = []
    for (k += 1; k < end && !isPunct(toks[k], ']');) {
      const item = sdlValueAt(toks, k, end)
      if (!item) return null
      items.push(item[0])
      k = item[1]
    }
    return k < end ? [{ kind: 'list', items }, k + 1] : null
  }
  if (t.value === '{') {
    const fields = sdlArgsIn(toks, k + 1, end, '}')
    return fields ? [{ kind: 'object', fields: fields[0] }, fields[1] + 1] : null
  }
  return null
}
/** `name: value` pairs from `toks[k]` up to the `close` punctuator: `[pairs, index of close]`, or `null` when malformed. */
function sdlArgsIn(
  toks: readonly SdlToken[],
  k: number,
  end: number,
  close: string,
): [SdlArg[], number] | null {
  const out: SdlArg[] = []
  while (k < end && !isPunct(toks[k], close)) {
    const name = toks[k]
    if (name?.kind !== 'name' || !isPunct(toks[k + 1], ':')) return null
    const value = sdlValueAt(toks, k + 2, end)
    if (!value) return null
    out.push({ name: name.value, value: value[0] })
    k = value[1]
  }
  return k < end ? [out, k] : null
}

/** A parsed `@name(args)` directive; `args` is `none` without a parenthesized list, `malformed` when it does not parse. */
interface SdlDirective {
  readonly name: string
  /** Source text (`@name(args)`), whitespace-collapsed, for evidence. */
  readonly text: string
  readonly args:
    | { readonly kind: 'none' }
    | { readonly kind: 'parsed'; readonly items: readonly SdlArg[] }
    | { readonly kind: 'malformed' }
}
const collapseSpace = (s: string): string => splitOn(s, isSpaceChar).join(' ')
/** Directives starting at `toks[k]`: [directives, next index]. */
function sdlDirectivesAt(
  text: string,
  toks: readonly SdlToken[],
  k: number,
): [SdlDirective[], number] {
  const out: SdlDirective[] = []
  while (isPunct(toks[k], '@') && toks[k + 1]?.kind === 'name') {
    const name = toks[k + 1]!.value
    k += 2
    if (!isPunct(toks[k], '(')) {
      out.push({ name, text: `@${name}`, args: { kind: 'none' } })
      continue
    }
    const close = closeTokenOf(toks, k)
    if (close < 0) {
      out.push({ name, text: `@${name}`, args: { kind: 'malformed' } })
      break
    }
    const parsed = sdlArgsIn(toks, k + 1, close + 1, ')')
    out.push({
      name,
      text: collapseSpace(`@${name}${text.slice(toks[k]!.start, toks[close]!.end)}`),
      args:
        parsed && parsed[1] === close
          ? { kind: 'parsed', items: parsed[0] }
          : { kind: 'malformed' },
    })
    k = close + 1
  }
  return [out, k]
}

/**
 * Access-restricting directive argument keys (GraphQL arguments are always named): graphql-tools `requires:`, `@hasRole(role:)` /
 * `roles:`, Amplify `rules:` / `groups:`, AppSync `cognito_groups:`, scope directives `scopes:`, `@hasPermission(permissions:)`.
 * Descriptive (`message:`, `reason:`) and unrelated (`fields:`, `maxAge:`, `scope:` of `@cacheControl`) arguments never count.
 */
const ACCESS_ARG_KEYS: ReadonlySet<string> = new Set([
  'requires',
  'require',
  'role',
  'roles',
  'rules',
  'group',
  'groups',
  'cognito_groups',
  'scopes',
  'permission',
  'permissions',
])
/**
 * Leaf value tokens of an access argument value. A non-group access strategy (`allow: owner|public|private`) admits callers by
 * ownership or authentication alone, so it contributes a non-role value that defeats the all-privileged test.
 */
function accessValueTokens(v: SdlValue): string[] {
  switch (v.kind) {
    case 'scalar':
      return valueTokens(v.text)
    case 'list':
      return v.items.flatMap(accessValueTokens)
    case 'object':
      return v.fields.flatMap(f =>
        f.name !== 'allow'
          ? accessValueTokens(f.value)
          : f.value.kind === 'scalar' && f.value.text.toLowerCase() === 'groups'
            ? []
            : ['open_access'],
      )
  }
}
/** Role values under the access argument keys of a parsed argument list, or `undefined` when no access key is present. */
function accessValues(args: readonly SdlArg[]): string[] | undefined {
  const access = args.filter(a => ACCESS_ARG_KEYS.has(a.name))
  return access.length ? access.flatMap(a => accessValueTokens(a.value)) : undefined
}
/**
 * Access semantics of one directive, from its grammar alone: it restricts when it carries an access argument key (its role is
 * the least-privileged admitted value) or its name carries privileged role vocabulary (`@admin`, `@isAdmin`, via the injected
 * `rolesInName`). Any other directive (`@deprecated`, `@cacheControl`, `@key`) is not an access directive. An argument list that
 * does not parse restricts without a role (fail closed: it never binds, and never lets a type-level role through).
 */
function directiveAccess(
  d: SdlDirective,
  t: SchemaRoleTools,
): { restricts: boolean; role?: string } {
  if (d.args.kind === 'malformed') return { restricts: true }
  const values = d.args.kind === 'parsed' ? accessValues(d.args.items) : undefined
  const role = values ? annotationRole(values, t) : t.privRoles(t.rolesInName(d.name))[0]
  return { restricts: values !== undefined || role !== undefined, ...(role ? { role } : {}) }
}
const isRoleDirective = (d: SdlDirective, t: SchemaRoleTools): boolean =>
  directiveAccess(d, t).restricts
/** Privileged role required by a directive list (any role-restricting directive suffices: directives compose with AND). */
function directiveRole(
  directives: readonly SdlDirective[],
  t: SchemaRoleTools,
): { role: string; directive: string } | undefined {
  for (const d of directives) {
    const role = directiveAccess(d, t).role
    if (role) return { role, directive: d.text }
  }
  return undefined
}
/** `: [[Type!]]!` type reference at `toks[k]`: index after it, or -1. */
function sdlTypeRefEnd(toks: readonly SdlToken[], k: number): number {
  if (!isPunct(toks[k], ':')) return -1
  for (k += 1; isPunct(toks[k], '[');) k += 1
  if (toks[k]?.kind !== 'name') return -1
  k += isPunct(toks[k + 1], '!') ? 2 : 1
  while (isPunct(toks[k], ']')) k += isPunct(toks[k + 1], '!') ? 2 : 1
  return k
}
/** Root operation fields of one type body: name token plus field-level directives. */
function sdlRootFields(
  text: string,
  toks: readonly SdlToken[],
): { name: SdlToken; dirs: SdlDirective[] }[] {
  const out: { name: SdlToken; dirs: SdlDirective[] }[] = []
  for (let k = 0; k < toks.length;) {
    while (toks[k]?.kind === 'string') k += 1 // field descriptions
    const name = toks[k]
    if (name?.kind !== 'name') break
    k += 1
    if (isPunct(toks[k], '(')) {
      const close = closeTokenOf(toks, k)
      if (close < 0) break
      k = close + 1
    }
    const ref = sdlTypeRefEnd(toks, k)
    if (ref < 0) continue
    const [dirs, next] = sdlDirectivesAt(text, toks, ref)
    k = next
    out.push({ name, dirs })
  }
  return out
}
type SdlRootKind = 'Query' | 'Mutation'
interface SdlRootType {
  readonly kind: SdlRootKind
  readonly typeDirs: readonly SdlDirective[]
  readonly fields: readonly { name: SdlToken; dirs: SdlDirective[] }[]
  /** Token index after the closing `}`. */
  readonly next: number
}
const isName = (t: SdlToken | undefined, value: string): boolean =>
  t?.kind === 'name' && t.value === value
/**
 * `[extend] type Query|Mutation [implements A & B] @dir(..)* { fields }` starting at `toks[k]` (SDL grammar, strict: any other
 * head token, such as a union `=` or a body-less extension, yields nothing).
 */
function sdlRootTypeAt(
  text: string,
  toks: readonly SdlToken[],
  k: number,
): SdlRootType | undefined {
  if (isName(toks[k], 'extend')) k += 1
  const kind = toks[k + 1]?.value
  if (
    !isName(toks[k], 'type') ||
    toks[k + 1]?.kind !== 'name' ||
    (kind !== 'Query' && kind !== 'Mutation')
  )
    return undefined
  k += 2
  if (isName(toks[k], 'implements')) {
    for (k += 1; isPunct(toks[k], '&') || toks[k]?.kind === 'name';) k += 1
  }
  const [typeDirs, open] = sdlDirectivesAt(text, toks, k)
  const close = isPunct(toks[open], '{') ? closeTokenOf(toks, open) : -1
  if (close < 0) return undefined
  return {
    kind,
    typeDirs,
    fields: sdlRootFields(text, toks.slice(open + 1, close)),
    next: close + 1,
  }
}
/** Root types among the top-level definitions of an SDL token stream (bracketed groups between them skipped). */
function sdlRootTypesIn(text: string, toks: readonly SdlToken[]): SdlRootType[] {
  const out: SdlRootType[] = []
  for (let k = 0; k < toks.length;) {
    const root = sdlRootTypeAt(text, toks, k)
    if (root) out.push(root)
    const close =
      !root && toks[k]?.kind === 'punct' && '([{'.includes(toks[k]!.value)
        ? closeTokenOf(toks, k)
        : k
    k = root ? root.next : close < 0 ? toks.length : close + 1
  }
  return out
}
/** Tokens from `from` through the close of the first top-level `{ .. }` block (one definition's extent). */
function sdlDefinitionTokens(text: string, from: number): SdlToken[] {
  const out: SdlToken[] = []
  let depth = 0
  for (let t = sdlTokenAt(text, from); t; t = sdlTokenAt(text, t.end)) {
    out.push(t)
    if (t.kind !== 'punct') continue
    if ('([{'.includes(t.value)) depth += 1
    else if (')]}'.includes(t.value) && ((depth -= 1) < 0 || (depth === 0 && t.value === '}')))
      return out
  }
  return out
}
const SDL_DOCUMENT_EXTS: ReadonlySet<string> = new Set(['.graphql', '.graphqls', '.gql'])
const SCRIPT_KINDS: ReadonlyMap<string, ts.ScriptKind> = new Map([
  ['.ts', ts.ScriptKind.TS],
  ['.mts', ts.ScriptKind.TS],
  ['.cts', ts.ScriptKind.TS],
  ['.tsx', ts.ScriptKind.TSX],
  ['.js', ts.ScriptKind.JS],
  ['.mjs', ts.ScriptKind.JS],
  ['.cjs', ts.ScriptKind.JS],
  ['.jsx', ts.ScriptKind.JSX],
])
const mentionsRootType = (s: string): boolean =>
  s.includes('type Query') || s.includes('type Mutation')
/** Template literal bodies (code-first `gql` / `typeDefs`) of a TS / JS file that mention a root type, via the TS AST. */
function templateSdlRegions(f: SchemaFile, kind: ts.ScriptKind): [number, number][] {
  const sf = ts.createSourceFile(f.rel, f.text, ts.ScriptTarget.Latest, false, kind)
  const out: [number, number][] = []
  const visit = (n: ts.Node): void => {
    if (ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateExpression(n)) {
      const from = n.getStart(sf) + 1,
        to = n.end - 1
      if (mentionsRootType(f.text.slice(from, to))) out.push([from, to])
      return
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
/** Offsets of host-language lines opening `[extend] type Query|Mutation` (SDL embedded in another language's strings). */
function rootTypeLineStarts(text: string): number[] {
  const out: number[] = []
  for (let lineAt = 0; lineAt < text.length;) {
    let at = lineAt
    while (text[at] === ' ' || text[at] === '\t') at += 1
    const isBlank = (i: number): boolean => text[i] === ' ' || text[i] === '\t'
    let kw = at
    if (text.startsWith('extend', at) && isBlank(at + 6)) for (kw = at + 6; isBlank(kw);) kw += 1
    if (text.startsWith('type', kw) && isBlank(kw + 4)) out.push(at)
    const nl = text.indexOf('\n', lineAt)
    lineAt = nl < 0 ? text.length : nl + 1
  }
  return out
}
/**
 * Root types of a schema file by its grammar: an SDL document is scanned whole (descriptions and comments are opaque tokens);
 * TS / JS template literals are located by the TS AST; other hosts (Python / Ruby string literals) anchor on lines opening a
 * root type head, each then parsed strictly as one SDL definition.
 */
function sdlRootTypes(f: SchemaFile): SdlRootType[] {
  if (SDL_DOCUMENT_EXTS.has(f.ext))
    return sdlRootTypesIn(f.text, sdlTokens(f.text, 0, f.text.length))
  const script = SCRIPT_KINDS.get(f.ext)
  if (script !== undefined)
    return templateSdlRegions(f, script).flatMap(([from, to]) =>
      sdlRootTypesIn(f.text, sdlTokens(f.text, from, to)),
    )
  return rootTypeLineStarts(f.text).flatMap(at => {
    const root = sdlRootTypeAt(f.text, sdlDefinitionTokens(f.text, at), 0)
    return root ? [root] : []
  })
}
export function sdlPremises(f: SchemaFile, t: SchemaRoleTools): SchemaRolePremise[] {
  const out: SchemaRolePremise[] = []
  for (const root of sdlRootTypes(f)) {
    for (const { name, dirs } of root.fields) {
      // A field-level role directive overrides the type-level one; when it admits a non-privileged role, nothing binds.
      const hit =
        directiveRole(dirs, t) ??
        (dirs.some(d => isRoleDirective(d, t)) ? undefined : directiveRole(root.typeDirs, t))
      if (!hit) continue
      const kind = root.kind.toLowerCase()
      out.push({
        kind: 'schema_role_annotation',
        resource: name.value.toLowerCase(),
        operationHint: gqlOperationHint(kind, name.value),
        requiredRoles: [hit.role],
        file: f.rel,
        line: lineOfOffset(f.text, name.start),
        evidenceSummary:
          `graphql ${kind} ${name.value} ${hit.directive} requires ${hit.role}`.slice(0, 200),
      })
    }
  }
  return out
}
