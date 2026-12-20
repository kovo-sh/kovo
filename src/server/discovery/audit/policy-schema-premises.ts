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

import {
  annotationRole,
  gqlOperationHint,
  isIdentifier,
  isLetterCode,
  isSpaceChar,
  isWordCode,
  lineOfOffset,
  splitOn,
  valueTokens,
  type SchemaRolePremise,
  type SchemaRoleTools,
} from './policy-schema-lexical.ts'
import { sdlPremises } from './policy-sdl-premises.ts'

export { readOpenApiSpecFiles } from './openapi-yaml-reader.ts'
export type { SchemaRolePremise, SchemaRoleTools } from './policy-schema-lexical.ts'

// ---- operation keys (one formatter per multiplexed transport) ------------------------------------------------------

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
