/**
 * Schema-level role premises and operation-key grammar for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 *   - operation keys: ONE formatter per multiplexed transport key
 *     (GraphQL resolver decorators and SDL fields share `gqlOperationHint`; Next.js Server Action export names and Phase-0
 *     action ids share `serverActionOperationHint`), so a code-first resolver and its SDL field bind the same `operationKey`;
 *   - `schema_role_annotation` premises from GraphQL SDL directives (`@auth(requires: ADMIN)`, `@hasRole(role: OWNER)`) and
 *     OpenAPI operation role extensions / privileged OAuth scopes (JSON, YAML, or `@openapi` JSDoc blocks);
 *   - boolean privilege flag guards (`if (!req.accountability?.admin) throw ..`, `if not user.is_staff: raise ..`);
 *   - NestJS declarative access policies with static `requiredPermissionFlags` (`policy-nest-permission-flags.ts`).
 *
 * Grammar only: role vocabulary is injected by the extractor (`SchemaRoleTools`), never matched here. 0-FP direction: an
 * annotation that also admits a non-privileged role, an OR'd security requirement without a privileged scope, an ownership
 * rule (`allow: owner`), or a boolean flag read that is not a negated deny condition yields nothing.
 */
import { METHODS } from 'node:http'
import ts from 'typescript-v6'
import { mintOperationKey, type CanonicalOperationKey } from '../../protocol/operation-key.ts'
import { COND_OPENERS, deniesOnMatch, trimSlashes } from './policy-callee-guards.ts'
import { buildMountPrefixResolver } from './policy-framework-prefixes.ts'
import {
  extractNestPermissionFlagHits,
  memberFlagGrants,
  type FlagGrantIndex,
} from './policy-nest-permission-flags.ts'
import { pairServerActionHolders } from './policy-source-walk.ts'
import { parseJsonOrYaml } from '../providers/phase0/surface-parsers.ts'
import { isRec, jsdocOpenApiDocs, SPEC_TEXT_RE, type SchemaFile } from './openapi-yaml-reader.ts'

export { readOpenApiSpecFiles } from './openapi-yaml-reader.ts'

// ---- lexical character classes (scanners below are character-level; no source-text regexes) -------------------------

/** ASCII `[A-Za-z0-9_]` (`\w`); false past the end of a string (`NaN`). */
const isWordCode = (c: number): boolean =>
  c === 0x5f || (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
const isLetterCode = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
/** ECMAScript WhiteSpace / LineTerminator (exactly the set `String.prototype.trim` strips). */
const isSpaceChar = (ch: string | undefined): boolean => !!ch && ch.trim() === ''
/** `[A-Za-z_]\w*`. */
const isIdentifier = (s: string): boolean =>
  s.length > 0 &&
  !(s.charCodeAt(0) >= 0x30 && s.charCodeAt(0) <= 0x39) &&
  [...s].every(ch => isWordCode(ch.charCodeAt(0)))
/** Split on separator characters, dropping empty pieces. */
function splitOn(s: string, isSep: (ch: string) => boolean): string[] {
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

// ---- operation keys (one formatter per multiplexed transport) ------------------------------------------------------

/**
 * `POST /graphql#gql:<kind>:<field>`: shared by resolver decorators and SDL fields. The transport path is the universal GraphQL
 * default, never inferred from file names; the host matcher binds the `#gql:` operation id on any GraphQL transport endpoint.
 */
const gqlOperationHint = (kind: string, field: string): CanonicalOperationKey =>
  mintOperationKey({
    method: 'POST',
    endpoint: '/graphql',
    opId: `gql:${kind.toLowerCase()}:${field}`,
  })
/**
 * C25: canonical `OperationKey` of a route-shaped role-premise operation hint (`METHOD /path[#opId]`, minted with the
 * identity path normalizer so REST keys stay byte-identical); a non-route hint (`delete team (deleteTeam)`) stays verbatim.
 */
export function canonicalRoleOperationKey(hint: string): string {
  const t = hint.trim()
  let verbEnd = 0
  while (isLetterCode(t.charCodeAt(verbEnd))) verbEnd += 1
  let pathAt = verbEnd
  while (isSpaceChar(t[pathAt])) pathAt += 1
  const path = t.slice(pathAt)
  return verbEnd > 0 && pathAt > verbEnd && path.startsWith('/') && ![...path].some(isSpaceChar)
    ? mintOperationKey({ method: t.slice(0, verbEnd), endpoint: path })
    : t
}
/** Identifier-valued string literal, else `undefined`. */
const identifierLiteral = (e: ts.Expression | undefined): string | undefined =>
  e && ts.isStringLiteral(e) && isIdentifier(e.text) ? e.text : undefined
/**
 * Operation name of a NestJS `@Query(..)` / `@Mutation(..)` decorator argument list (TS AST): an options-object `name:` string,
 * else a leading string argument. Comments and unrelated string literals in the argument text never name the operation.
 */
function nestGqlDecoratorOpName(decoArgs: string): string | undefined {
  const sf = ts.createSourceFile('decorator.ts', `f(${decoArgs}\n)`, ts.ScriptTarget.Latest, false)
  const stmt = sf.statements.length === 1 ? sf.statements[0] : undefined
  if (!stmt || !ts.isExpressionStatement(stmt) || !ts.isCallExpression(stmt.expression))
    return undefined
  const args = stmt.expression.arguments
  for (const arg of args) {
    if (!ts.isObjectLiteralExpression(arg)) continue
    for (const p of arg.properties) {
      const key =
        p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : ''
      const named =
        key === 'name' && ts.isPropertyAssignment(p) ? identifierLiteral(p.initializer) : undefined
      if (named) return named
    }
  }
  return identifierLiteral(args[0])
}
/** Operation key of a NestJS `@Query(..)` / `@Mutation(..)` decorator: explicit `name:` / leading string, else the method name. */
export function nestGqlOperationHint(kind: string, decoArgs: string, method: string): string {
  return gqlOperationHint(kind, nestGqlDecoratorOpName(decoArgs) ?? method)
}

export interface NextServerActionBinding {
  readonly actionId: string
  readonly exportName?: string
  readonly actionName?: string
  readonly pagePath?: string
  readonly pageRoute?: string
  readonly origin?: string
}
export interface ResolvedServerAction {
  readonly actionId: string
  readonly pageRoute: string
}
/** `POST <pageRoute>#next-action:<id>`: the one key shape for a paired Server Action (ids are case-insensitive hex). */
export const serverActionOperationHint = (a: ResolvedServerAction): CanonicalOperationKey =>
  mintOperationKey({
    method: 'POST',
    endpoint: a.pageRoute,
    opId: `next-action:${a.actionId.toLowerCase()}`,
  })
/** Fail closed: an id with whitespace / NUL or a key delimiter (`#`, `?`) cannot mint a `#next-action:` opId, so never binds. */
const isBadServerActionId = (id: string): boolean =>
  [...id].some(ch => ch === '\0' || ch === '#' || ch === '?' || isSpaceChar(ch))
function normServerActionPage(a: Pick<NextServerActionBinding, 'pagePath' | 'pageRoute'>): string {
  const raw = (a.pagePath ?? a.pageRoute ?? '/').trim()
  if (!raw) return '/'
  const rooted = raw.startsWith('/') ? raw : `/${raw}`
  const cut = [rooted.indexOf('?'), rooted.indexOf('#')].filter(i => i >= 0)
  let clean = cut.length ? rooted.slice(0, Math.min(...cut)) : rooted
  while (clean.includes('//')) clean = clean.replaceAll('//', '/')
  return clean.length > 1 && clean.endsWith('/') ? clean.slice(0, -1) : clean || '/'
}
/** Export-name key: case-insensitive, surrounding whitespace ignored (one rule for source exports and Phase-0 names). */
export const serverActionNameKey = (name: string): string => name.trim().toLowerCase()
/**
 * Phase-0 Server Actions keyed by export name; a concrete page route wins over the `/` fallback for the SAME action id.
 * Fail closed (BH21-01): an export name shared by two distinct action ids is ambiguous and never binds by name alone.
 */
export function buildServerActionMap(
  actions: readonly NextServerActionBinding[] | undefined,
): Map<string, ResolvedServerAction> {
  const byName = new Map<string, ResolvedServerAction>()
  const ambiguous = new Set<string>()
  for (const a of actions ?? []) {
    const actionId = typeof a.actionId === 'string' ? a.actionId.trim() : ''
    const rawName = serverActionNameKey(a.exportName ?? a.actionName ?? '')
    if (!actionId || isBadServerActionId(actionId) || !rawName) continue
    const pageRoute = normServerActionPage(a)
    const prev = byName.get(rawName)
    if (prev && prev.actionId.toLowerCase() !== actionId.toLowerCase()) ambiguous.add(rawName)
    else if (!prev || (prev.pageRoute === '/' && pageRoute !== '/'))
      byName.set(rawName, { actionId, pageRoute })
  }
  for (const name of ambiguous) byName.delete(name)
  return byName
}
/** A `'use server'` declaration (or a lead on one): export name plus its declaration site. */
interface ServerActionHolder {
  readonly name: string
  readonly file: string
  readonly start: number
}
/**
 * Export-name keys declared by more than one `'use server'` unit (or lead file): a name-only Phase-0 binding cannot tell
 * which declaration an action id belongs to, so every holder of such a name stays unbound (BH21-01, fail closed).
 */
function collidingServerActionNames(holders: readonly ServerActionHolder[]): ReadonlySet<string> {
  const sites = new Map<string, Set<string>>()
  for (const h of holders) {
    const key = serverActionNameKey(h.name)
    sites.set(key, (sites.get(key) ?? new Set()).add(`${h.file}:${h.start}`))
  }
  return new Set([...sites].filter(([, s]) => s.size > 1).map(([k]) => k))
}
/**
 * Name-only Server Action binder over the declarations in scope: the unique Phase-0 action for an export name, `null` when
 * the name is ambiguous (declared at more than one site, or shared by distinct action ids), `undefined` when unknown.
 */
export function serverActionNameBinder(
  actions: readonly NextServerActionBinding[] | undefined,
  holders: readonly ServerActionHolder[],
): (name: string, file?: string) => ResolvedServerAction | null | undefined {
  const byName = buildServerActionMap(actions)
  const shared = collidingServerActionNames(holders)
  const paired = new Map<string, ReadonlyMap<string, ResolvedServerAction>>()
  return (name, file) => {
    const key = serverActionNameKey(name)
    if (!shared.has(key)) return byName.get(key)
    // C26: a colliding name binds only through a unique (pageRoute, action dir) bijection (`pairServerActionHolders`).
    let pairs = paired.get(key)
    if (!pairs) paired.set(key, (pairs = pairCollidingServerActions(key, actions, holders)))
    return (file === undefined ? undefined : pairs.get(file)) ?? null
  }
}
/** Holder file -> Phase-0 action of one colliding export name, when the route pairing is a unique bijection. */
function pairCollidingServerActions(
  key: string,
  actions: readonly NextServerActionBinding[] | undefined,
  holders: readonly ServerActionHolder[],
): Map<string, ResolvedServerAction> {
  const pages = new Map<string, string[]>()
  for (const a of actions ?? []) {
    const id = typeof a.actionId === 'string' ? a.actionId.trim() : ''
    if (!id || isBadServerActionId(id)) continue
    if (serverActionNameKey(a.exportName ?? a.actionName ?? '') !== key) continue
    pages.set(id.toLowerCase(), [...(pages.get(id.toLowerCase()) ?? []), normServerActionPage(a)])
  }
  const files = holders.filter(h => serverActionNameKey(h.name) === key).map(h => h.file)
  const ids = [...pages].map(([id, ps]) => ({ id, pages: ps }))
  const pick = (id: string): string => pages.get(id)!.find(p => p !== '/') ?? '/'
  const pairs = pairServerActionHolders(files, ids)
  return new Map([...pairs].map(([f, id]) => [f, { actionId: id, pageRoute: pick(id) }]))
}
interface ServerActionLeadLike {
  readonly file?: string
  readonly line?: number
  readonly enclosingSymbol: string
  readonly routeHint?: string
  readonly nextActionId?: string
  readonly operationHint: string
  readonly rolePremise: { readonly operationHint: string }
}
/** Bind Phase-0 discovered Next.js Server Actions (`POST <pageRoute>#next-action:<id>`) onto pre-extracted `'use server'` leads. */
export function bindServerActionsToPolicyLeads<L extends ServerActionLeadLike>(
  leads: readonly L[],
  actions: readonly NextServerActionBinding[] | undefined,
): readonly L[] {
  if (!actions?.length || leads.length === 0) return leads
  const actionFor = serverActionNameBinder(
    actions,
    leads.map(l => ({ name: l.enclosingSymbol, file: l.file ?? '', start: l.line ?? 0 })),
  )
  return leads.map(lead => {
    if (lead.nextActionId || lead.routeHint?.includes('#next-action:')) return lead
    const hit = actionFor(lead.enclosingSymbol, lead.file)
    if (!hit || (lead.routeHint && lead.routeHint.trim().startsWith('/'))) return lead
    const routeHint = serverActionOperationHint(hit)
    return {
      ...lead,
      routeHint,
      operationHint: routeHint,
      nextActionId: hit.actionId,
      rolePremise: { ...lead.rolePremise, operationHint: routeHint },
    }
  })
}

// ---- schema role annotations: GraphQL SDL directives + OpenAPI role extensions ------------------------------------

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
function valueTokens(v: string): string[] {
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

// GraphQL SDL lexical grammar: names (dotted enum paths tolerated), strings / block strings, numbers, single-char punctuators;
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
 * The least-privileged role an annotation admits, when EVERY admitted value is a privileged role (`[ADMIN, OWNER]` -> admin);
 * `[ADMIN, USER]` (a non-privileged alternative) and value-less annotations yield nothing.
 */
function annotationRole(values: readonly string[], t: SchemaRoleTools): string | undefined {
  const roles = values.map(v => t.privRoles(t.rolesInArgs(v))[0])
  if (!roles.length || roles.some(r => !r)) return undefined
  return t.rankRoles(roles as string[]).pop()
}
const lineOfOffset = (text: string, at: number): number => text.slice(0, at).split('\n').length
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
function sdlPremises(f: SchemaFile, t: SchemaRoleTools): SchemaRolePremise[] {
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

const asList = (v: unknown): string[] =>
  Array.isArray(v)
    ? v.filter((x): x is string => typeof x === 'string')
    : typeof v === 'string'
      ? splitOn(v, ch => ch === ',' || isSpaceChar(ch))
      : []
/** OpenAPI role extension keys `x-[required-|allowed-]role[s]` (case-insensitive). */
const isRoleExtensionKey = (key: string): boolean => {
  const k = key.toLowerCase()
  const rest = ['x-required-', 'x-allowed-', 'x-'].find(p => k.startsWith(p))
  return rest !== undefined && (k.slice(rest.length) === 'role' || k.slice(rest.length) === 'roles')
}
/** Scope separators (`admin:write`, `org.admin`, `admin/read`, `super-admin`) read as word breaks. */
const scopeWords = (s: string): string =>
  [...s].map(ch => (ch === ':' || ch === '.' || ch === '/' || ch === '-' ? ' ' : ch)).join('')
/** Path of a server URL (`https://api.example/v1` -> `/v1`); a URL without a `scheme://host` prefix is kept verbatim. */
function serverUrlPath(url: string): string {
  const sep = url.indexOf('://')
  if (sep <= 0 || ![...url.slice(0, sep)].every(ch => isLetterCode(ch.charCodeAt(0)))) return url
  const slash = url.indexOf('/', sep + 3)
  return slash === sep + 3 ? url : slash < 0 ? '' : url.slice(slash)
}
/** OAS path-item operation key: a Node wire `METHODS` token, lower-case (fixed fields are case-sensitive); never `x-*` / `servers`. */
const isOasOperationKey = (key: string): boolean =>
  key === key.toLowerCase() && METHODS.includes(key.toUpperCase())
/** Privileged role of a security requirement list: every OR'd requirement must carry a privileged scope (any AND'd scheme). */
function scopeRole(security: unknown, t: SchemaRoleTools): string | undefined {
  if (!Array.isArray(security) || security.length === 0) return undefined
  const perReq = security.map(req =>
    isRec(req)
      ? t
          .rankRoles(
            Object.values(req)
              .flatMap(asList)
              .flatMap(s => t.privRoles(t.rolesInArgs(scopeWords(s)))),
          )
          .pop()
      : undefined,
  )
  return perReq.some(r => !r) ? undefined : t.rankRoles(perReq as string[]).pop()
}
function openApiPremises(
  doc: unknown,
  rel: string,
  text: string,
  t: SchemaRoleTools,
): SchemaRolePremise[] {
  if (!isRec(doc) || !isRec(doc.paths)) return []
  const servers = Array.isArray(doc.servers)
    ? doc.servers.map(s => (isRec(s) && typeof s.url === 'string' ? serverUrlPath(s.url) : ''))
    : []
  const base =
    typeof doc.basePath === 'string'
      ? doc.basePath
      : servers.length && servers.every(s => s === servers[0])
        ? servers[0]!
        : ''
  const out: SchemaRolePremise[] = []
  for (const [path, item] of Object.entries(doc.paths)) {
    if (!path.startsWith('/') || !isRec(item)) continue
    for (const [method, op] of Object.entries(item)) {
      if (!isOasOperationKey(method) || !isRec(op)) continue
      const ext = [...Object.entries(op), ...Object.entries(item)].find(([k]) =>
        isRoleExtensionKey(k),
      )
      const extRole = ext ? annotationRole(asList(ext[1]).flatMap(valueTokens), t) : undefined
      const role = ext ? extRole : scopeRole(op.security ?? doc.security, t)
      if (!role) continue
      const full = `/${[base, path].map(trimSlashes).filter(Boolean).join('/')}`,
        hint = `${method.toUpperCase()} ${full}`
      const at = text.indexOf(path),
        annotation = ext ? `${ext[0]}=[${asList(ext[1]).join(',')}]` : 'security scope'
      out.push({
        kind: 'schema_role_annotation',
        resource:
          full
            .split('/')
            .filter(s => s && !s.includes('{') && !s.includes(':'))
            .pop() ?? full,
        operationHint: hint,
        requiredRoles: [role],
        file: rel,
        line: at < 0 ? 1 : lineOfOffset(text, at),
        evidenceSummary: `openapi ${hint} ${annotation} requires ${role}`.slice(0, 200),
      })
    }
  }
  return out
}
/** Schema role premises across SDL files (incl. code-first `typeDefs`), OpenAPI JSON / YAML specs, and `@openapi` JSDoc blocks. */
export function extractSchemaRolePremises(
  files: readonly SchemaFile[],
  tools: SchemaRoleTools,
  guardIndex?: FlagGrantIndex,
): SchemaRolePremise[] {
  const out: SchemaRolePremise[] = []
  for (const f of files) {
    if (f.text.includes('type Query') || f.text.includes('type Mutation'))
      out.push(...sdlPremises(f, tools))
    if ((f.ext === '.json' || f.ext === '.yaml' || f.ext === '.yml') && SPEC_TEXT_RE.test(f.text)) {
      out.push(...openApiPremises(parseJsonOrYaml(f.text), f.rel, f.text, tools))
    } else if (f.text.includes('@openapi') || f.text.includes('@swagger')) {
      for (const doc of jsdocOpenApiDocs(f.text))
        out.push(...openApiPremises(doc, f.rel, f.text, tools))
    }
  }
  out.push(...nestPermissionFlagPremises(files, tools, guardIndex))
  const seen = new Set<string>()
  return out.filter(
    p =>
      !seen.has(`${p.operationHint}|${p.requiredRoles[0]}`) &&
      !!seen.add(`${p.operationHint}|${p.requiredRoles[0]}`),
  )
}

/**
 * NestJS resolver / controller methods behind a static `requiredPermissionFlags` access policy or a `canActivate`-proven static
 * flag factory (role injected via tools). The policy requires ALL its flags, so it binds admin when at least one flag is held by
 * no non-privileged role preset in the repo (`memberGrantedFlags`, structural); a list of member-granted flags only binds
 * nothing (0-FP: member-held capabilities never imply admin). Flag names never decide. `guardIndex` drops vacuous guards.
 */
function nestPermissionFlagPremises(
  files: readonly SchemaFile[],
  t: SchemaRoleTools,
  guardIndex?: FlagGrantIndex,
): SchemaRolePremise[] {
  const role = t.privRoles(t.rolesInArgs('ADMIN'))[0]
  if (!role) return []
  const mount = buildMountPrefixResolver(files) // `setGlobalPrefix` / `RouterModule` mounts: concrete wire keys
  // Structural member presets (repo role-permission arrays), never flag-name guessing: a member-held flag never binds.
  const granted = guardIndex?.memberGranted ?? memberFlagGrants(files, t)
  return extractNestPermissionFlagHits(files, guardIndex, mount).flatMap(({ rel, hits }) =>
    hits.flatMap(h => {
      const exclusive = h.flags.filter(f => !granted(f))
      if (!exclusive.length) return []
      return [
        {
          kind: 'schema_role_annotation' as const,
          resource: h.method.toLowerCase(),
          operationHint: h.gql
            ? nestGqlOperationHint(h.gql.kind, h.gql.decoArgs, h.method)
            : h.route!,
          requiredRoles: [role],
          file: rel,
          line: h.line,
          evidenceSummary:
            `nest ${h.gql?.kind ?? 'route'} ${h.method} requiredPermissionFlags ${exclusive.join('|')} requires ${role}${
              h.authPrincipals ? ` principals ${h.authPrincipals.join('|')}` : ''
            }`.slice(0, 200),
        },
      ]
    }),
  )
}

// ---- boolean privilege flag guards ---------------------------------------------------------------------------------

/** Property-chain read, optionally negated / compared to a boolean (`!req.accountability?.admin`, `u.is_admin !== true`). */
export const BOOLEAN_FLAG_READ_RE =
  /(?:\bnot\s+|!\s*)?(?:[A-Za-z_$][\w$]*(?:\?\.|\.|->))+([A-Za-z_$][\w$]*)\b(?!\s*(?:[(?.]|->))(?:\s*([!=]==?)\s*(true|false)\b)?/gi
/** Open condition on the current line: from the first shared `COND_OPENERS` keyword after the last `;` / `{` / `}` to the end. */
function openFlagCondition(lineBefore: string): string | undefined {
  let from = 0
  for (let i = 0; i < lineBefore.length; i += 1) if (';{}'.includes(lineBefore[i]!)) from = i + 1
  for (let i = from; i < lineBefore.length;) {
    let end = i
    while (isWordCode(lineBefore.charCodeAt(end))) end += 1
    if (end === i) i += 1
    else if (COND_OPENERS.has(lineBefore.slice(i, end))) return lineBefore.slice(i)
    else i = end
  }
  return undefined
}
/** The text before the read ends in a negation (`!x.admin`, `!(x.admin`): the read sits under a further negation. */
function endsInNegation(lineBefore: string): boolean {
  let tail = lineBefore.trimEnd()
  if (tail.endsWith('(')) tail = tail.slice(0, -1).trimEnd()
  return tail.endsWith('!')
}
/**
 * Boolean privilege flag guard: a negated flag read (`!x.admin`, `x.admin !== true`, `x.admin === false`, `not x.is_staff`,
 * `unless x.admin`) in an `if` / `unless` condition whose consequent denies (shared `deniesOnMatch` grammar). `flagRoles` maps the flag name to its privileged
 * role(s) (`is_active` maps to none: never a guard). Any other read (data scoping, ternaries, grant fast-paths) yields nothing.
 */
export function booleanFlagGuardPart(
  m: RegExpExecArray,
  before: string,
  post: string,
  flagRoles: (flag: string) => string[],
): { readonly roles: string[] } | undefined {
  const roles = flagRoles(m[1] ?? '')
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1),
    cond = openFlagCondition(lineBefore)
  if (!roles.length || !cond) return undefined
  const read = m[0]
  const prefixNeg =
      read.startsWith('!') || (read.toLowerCase().startsWith('not') && isSpaceChar(read[3])),
    cmp = m[2]
  const negated = cmp
    ? !prefixNeg && cmp.startsWith('!') === ((m[3] ?? '').toLowerCase() === 'true')
    : prefixNeg
  if (negated === cond.startsWith('unless') || endsInNegation(lineBefore)) return undefined
  const after = m.input.slice(m.index + m[0].length)
  return deniesOnMatch(lineBefore, `${m[0]}${after}`, post) ? { roles } : undefined
}
