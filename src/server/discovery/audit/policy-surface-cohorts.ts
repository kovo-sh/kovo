/**
 * Cross-file Surface Cohorts + role-lattice amplification (defensive white-box QA, `$0` LLM). A cohort groups handlers
 * of one visible surface across files: REST mount prefix (incl. `@Controller`), GraphQL root entity (every `@Resolver`
 * of one entity), tRPC (sub-)router over split procedure files, or a `'use server'` action family; leads compare only
 * siblings of one operation class (read vs mutation). ADVISORY leads only (never kernel premises), structural geometry
 * only (zero domain vocabulary): `cohort_guard_divergence` (no explicit guard while >= 50% of cohort siblings carry one)
 * and `privilege_lattice_amplification` (a strictly wider admitted role set than its role-guarded siblings, by set
 * inclusion). Also hosts the route-table grammar and tRPC router-dir keys (grammar only; roles are injected).
 */
import ts from 'typescript-v6'
import { boundCallee } from './cam-guard-ts-handlers.ts'
import { identifiersIn, type RepoSourceFile } from './data-access-obligations.ts'
import { stripStrings } from './policy-callee-guards.ts'

/** v11 recall-biased guard strength ladder per handler (weakest first). Upstream lead signal ONLY. */
export type GuardStrengthTier = 'none' | 'authn_only' | 'weak_perm' | 'role_perm' | 'owner_only'

export const resKey = (s: string): string => s.replace(/[^A-Za-z0-9]/g, '').toLowerCase()
export const joinPath = (a = '', b = ''): string =>
  `/${[a, b]
    .map(s => s.replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/')}`

// ---- tRPC router directories ------------------------------------------------------------------------------------

export const trpcRouterName = (raw: string): string =>
  raw.replace(/Router$/, '').replace(/[-_](?:router|routes?)$/i, '')
const NON_GROUP_DIRS: ReadonlySet<string> = new Set(
  'src app apps packages server api trpc routers router routes procedures controllers handlers resolvers'
    .split(' ')
    .concat('endpoints actions utils lib helpers middleware shared common types'.split(' ')),
)
export type TrpcRouterDir = {
  readonly dir: string
  readonly routerName: string
  readonly resource: string
}
/** Split-file tRPC router directory (`routers/project/*.ts`, `project-router/*.ts`) shared by its procedure files. */
export function trpcRouterDirInfo(rel: string): TrpcRouterDir | undefined {
  const parts = rel.split('/').filter(Boolean)
  if (parts.length < 2) return undefined
  const dir = parts.slice(0, -1).join('/'),
    parent = parts[parts.length - 2]!
  const gp = parts.length >= 3 ? parts[parts.length - 3]!.toLowerCase() : ''
  const inGroupDir =
    gp === 'routers' || gp === 'router' || parts.slice(0, -1).some(s => s.toLowerCase() === 'trpc')
  const named = /^[\w-]+[-_]router$/i.test(parent)
  if (!named && !(inGroupDir && !NON_GROUP_DIRS.has(parent.toLowerCase()))) return undefined
  const routerName = trpcRouterName(parent)
  return { dir, routerName, resource: resKey(routerName) }
}

// ---- route tables (Rails / Laravel / Express / Go) ----------------------------------------------------------------

export type RouteEntry<G> = { readonly hint: string; readonly guards: G[] }
const RAILS_ROUTE_RE =
  /\b(get|post|put|patch|delete)\s+['"]([^'"]+)['"]\s*,\s*to:\s*['"]([\w/]+)#(\w+)['"]/
const LARAVEL_ROUTE_RE =
  /Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]\s*,\s*\[\s*(\w+)::class\s*,\s*['"](\w+)['"]\s*\]\s*\)(.*)$/
const GENERIC_ROUTE_RE =
  /\.(get|post|put|patch|delete|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|HandleFunc|Handle)\(\s*['"`](\/[^'"`]*)['"`]\s*,(.*)/
export const isRouteLine = (l: string): boolean =>
  RAILS_ROUTE_RE.test(l) || LARAVEL_ROUTE_RE.test(l) || GENERIC_ROUTE_RE.test(l)
export const ROUTE_FILE_RE =
  /Route::|routes\.draw|\.(?:get|post|put|patch|delete|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*['"`]\//

/**
 * Handler name of a generic registration's argument tail (`mw, ctl.update.bind(this))`): a bound terminal handler keys
 * by its callee's member (`update`, never the bound receiver `this`); any other tail keeps its last identifier.
 */
function routeHandlerName(rest: string): string | undefined {
  if (rest.includes('.bind')) {
    const sf = ts.createSourceFile('route.ts', `_(${rest}`, ts.ScriptTarget.Latest, true)
    const st = sf.statements[0]
    const call = st && ts.isExpressionStatement(st) ? st.expression : undefined
    const last = call && ts.isCallExpression(call) ? call.arguments.at(-1) : undefined
    const callee = last && last !== boundCallee(last) ? boundCallee(last) : undefined
    if (callee && ts.isPropertyAccessExpression(callee)) return callee.name.text
    if (callee && ts.isIdentifier(callee)) return callee.text
  }
  return identifiersIn(rest).pop()
}

/** Route registrations keyed `resource#action` and `#handler`, with route-level + group guards (`detect`). */
export function collectRoutes<G>(
  f: RepoSourceFile,
  detect: (text: string, line: number) => G[],
  normRes: (cls: string) => string,
  into: Map<string, RouteEntry<G>[]>,
): void {
  const lines = f.text.split('\n'),
    scopes: Array<{ minDepth: number; guards: G[] }> = []
  let depth = 0
  lines.forEach((l, i) => {
    const before = depth,
      gs = detect(l, i + 1)
    const rails = RAILS_ROUTE_RE.exec(l),
      lara = rails ? null : LARAVEL_ROUTE_RE.exec(l)
    const gen = rails || lara ? null : GENERIC_ROUTE_RE.exec(l)
    for (const ch of stripStrings(l)) depth += ch === '{' ? 1 : ch === '}' ? -1 : 0
    while (scopes.length && depth < scopes[scopes.length - 1]!.minDepth) scopes.pop()
    const active = scopes.flatMap(s => s.guards)
    const add = (key: string, method: string, path: string, own: G[]): void => {
      const verb = method.toUpperCase().replace('HANDLEFUNC', 'ANY').replace('HANDLE', 'ANY')
      const entry = { hint: `${verb} ${path}`, guards: [...active, ...own] }
      into.set(key, [...(into.get(key) ?? []), entry])
    }
    const railsCtl = rails ? resKey(rails[3]!.split('/').pop()!) : ''
    if (rails) add(`${railsCtl}#${rails[4]!.toLowerCase()}`, rails[1]!, rails[2]!, gs)
    else if (lara) {
      const own = detect(lara[5] ?? '', i + 1)
      add(`${normRes(lara[3]!)}#${lara[4]!.toLowerCase()}`, lara[1]!, joinPath('', lara[2]!), own)
    } else if (gen) {
      const h = routeHandlerName(gen[3] ?? '')
      if (h) add(`#${h.toLowerCase()}`, gen[1]!, gen[2]!, gs)
    } else if (gs.length && /\b(?:group|Group|use|Use)\s*\(/.test(l))
      scopes.push({ minDepth: depth > before ? before + 1 : before, guards: gs })
  })
}

// ---- surface cohort keys ------------------------------------------------------------------------------------------

/** One handler as the cohort pass sees it (projected by the policy extractor after guard resolution). */
export interface SurfaceCohortUnit {
  readonly file: string
  readonly line: number
  readonly resource: string
  readonly cls?: string
  readonly routeHint?: string
  readonly isServerAction: boolean
  readonly read: boolean
  readonly tier: GuardStrengthTier
  /** Roles admitted by each resolved guard (one list per guard; guards compose with AND). */
  readonly guardRoles: readonly (readonly string[])[]
}
const SUFFIXES =
  'controller controllers resolver resolvers router routes route service handler api index'
const SUFFIX_WORDS: ReadonlySet<string> = new Set(SUFFIXES.split(' '))
const nameWords = (s: string): string[] =>
  s
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
/** Leading entity word of a class / file stem (`ProjectActivityResolver` / `project-activity.resolver` -> `project`). */
export function entityOf(s: string): string {
  const w = nameWords(s).find(x => !SUFFIX_WORDS.has(x)) ?? resKey(s)
  return w.length > 3 && w.endsWith('s') && !w.endsWith('ss') ? w.slice(0, -1) : w
}
const fileStem = (rel: string): string => (rel.split('/').pop() ?? rel).replace(/\..*$/, '')
const dirOf = (rel: string): string => rel.split('/').slice(0, -1).join('/')
/** REST mount prefix: leading `api` / version / param segments plus the first resource segment. */
export function restMountPrefix(path: string): string {
  const out: string[] = []
  for (const s of path.split('/').filter(Boolean)) {
    out.push(s)
    if (s !== 'api' && !/^v\d+$/i.test(s) && !/^[:{[*$]/.test(s)) break
  }
  return `/${out.join('/')}`
}
/** `@Resolver(() => Project)` / `@Resolver('Project')` type argument above `class <cls>` (the GraphQL root entity). */
function resolverEntityOf(lines: readonly string[], cls: string | undefined): string | undefined {
  const at = cls
    ? lines.findIndex(l => l.includes(`class ${cls} `) || l.endsWith(`class ${cls}`))
    : lines.length // no class known (route-IR record): the file's resolver decorator
  for (let k = at - 1; k >= 0 && (!cls || k >= at - 8); k -= 1) {
    const m = /@Resolver\(\s*(?:\(\s*\)\s*=>\s*)?\[?\s*['"]?([A-Za-z_]\w*)/.exec(lines[k] ?? '')
    if (m) return entityOf(m[1]!)
  }
  return undefined
}
/** Cross-file cohort key of one handler (single-file `file|resource` only when no surface is known). */
export type CohortSurface = Pick<SurfaceCohortUnit, 'file' | 'resource' | 'isServerAction'> &
  Partial<Pick<SurfaceCohortUnit, 'cls' | 'routeHint'>>
export function surfaceCohortKey(u: CohortSurface, lines: readonly string[] = []): string {
  const hint = u.routeHint ?? ''
  if (hint.includes('#gql:'))
    return `graphql|${resolverEntityOf(lines, u.cls) ?? entityOf(u.cls ?? fileStem(u.file))}`
  const trpc = /^[A-Z]+ \/api\/trpc\/([\w.]+)/.exec(hint)?.[1]?.split('.')
  if (trpc) return `trpc|${trpc.slice(0, Math.max(1, trpc.length - 1)).join('.')}`
  if (u.isServerAction || hint.includes('#next-action:'))
    return `action|${dirOf(u.file)}|${entityOf(fileStem(u.file))}`
  const rest = /^[A-Z]+ (\/[^\s#]*)$/.exec(hint)?.[1]
  return rest ? `rest|${restMountPrefix(rest)}` : `unit|${u.file}|${u.resource}`
}

// ---- advisory cohort leads ----------------------------------------------------------------------------------------

export type SurfaceCohortLeadKind = 'privilege_lattice_amplification' | 'cohort_guard_divergence'
/** One advisory cohort lead: the handler location the extractor joins / ranks into its weak-guard leads (never a premise). */
export interface SurfaceCohortLead {
  readonly kind: SurfaceCohortLeadKind
  readonly file: string
  readonly line: number
  readonly guardStrengthTier: GuardStrengthTier
  readonly read: boolean
}
export interface SurfaceCohortTools {
  readonly linesOf: (rel: string) => readonly string[] | undefined
  readonly maxLeads: number
}
const GUARDED_TIERS = new Set<GuardStrengthTier>(['weak_perm', 'role_perm', 'owner_only'])

/** Role set a handler admits: the intersection of its role-naming guards (guards compose with AND); else undefined. */
function admittedRoles(u: SurfaceCohortUnit): ReadonlySet<string> | undefined {
  let set: Set<string> | undefined
  for (const roles of u.guardRoles.filter(r => r.length > 0))
    set = new Set(set ? [...set].filter(r => roles.includes(r)) : roles)
  return set
}
/** `a` strictly inside `b`: every role `a` admits, `b` admits too, and `b` admits more (pure set inclusion). */
const strictSubset = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  a.size < b.size && [...a].every(x => b.has(x))

/**
 * Advisory cohort leads by structural cohort geometry only (cohort = surface key x read / mutation class; zero domain
 * vocabulary), bounded by `maxLeads`:
 *  - `cohort_guard_divergence`: a handler with no explicit authz / role guard while >= 50% of its cohort siblings carry one;
 *  - `privilege_lattice_amplification`: a role-guarded handler admitting a strictly wider role set (`S_sib ⊂ S_u`) than
 *    >= 50% of its role-guarded cohort siblings.
 */
export function extractSurfaceCohortLeads(
  units: readonly SurfaceCohortUnit[],
  tools: SurfaceCohortTools,
): { readonly leads: SurfaceCohortLead[]; readonly truncated: boolean } {
  const cohorts = new Map<string, SurfaceCohortUnit[]>()
  for (const u of units) {
    const key = `${u.read ? 'read' : 'mutation'}|${surfaceCohortKey(u, tools.linesOf(u.file))}`
    cohorts.set(key, [...(cohorts.get(key) ?? []), u])
  }
  const all: SurfaceCohortLead[] = []
  const lead = (u: SurfaceCohortUnit, kind: SurfaceCohortLeadKind) =>
    all.push({ kind, file: u.file, line: u.line, guardStrengthTier: u.tier, read: u.read })
  for (const hs of cohorts.values()) {
    for (const u of hs) {
      const sibs = hs.filter(s => s !== u)
      if (!GUARDED_TIERS.has(u.tier)) {
        const guarded = sibs.filter(s => GUARDED_TIERS.has(s.tier))
        if (guarded.length && guarded.length * 2 >= sibs.length) lead(u, 'cohort_guard_divergence')
        continue
      }
      const mine = admittedRoles(u)
      const roleSibs = sibs.flatMap(s => admittedRoles(s) ?? [])
      const narrower = mine ? roleSibs.filter(r => strictSubset(r, mine)) : []
      if (mine && narrower.length && narrower.length * 2 >= roleSibs.length)
        lead(u, 'privilege_lattice_amplification')
    }
  }
  return { leads: all.slice(0, tools.maxLeads), truncated: all.length > tools.maxLeads }
}
