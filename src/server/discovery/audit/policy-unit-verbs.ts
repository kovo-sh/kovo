/**
 * Structural unit verbs / scopes and Laravel `Gate::define` registrations of the policy model extractor
 * (`policy-model-extractor.ts`).
 */
import { walkDecl, walkStmts } from '../syntax/flow.ts'
import type { Expr, ParsedSyntaxFile } from '../syntax/polyglot-ir.ts'
import { isStaticCall } from './policy-model-extractor-helpers.ts'
import type { PolicyGuardKind, PolicyLanguage, PolicyScope, Unit } from './policy-model-types.ts'
import { residualDenyText } from './privilege-tier-lattice.ts' // C21 privilege-tier lattice
import { ROLE_LADDER } from './policy-role-vocabulary.ts'

/**
 * Authentication-only markers (session / login / JWT checks that carry no role or permission). Guard detection drops
 * them on purpose (they are not role guards for the sibling-divergence premises); they only lift a `none` tier to
 * `authn_only` for the recall-lead tiering below.
 */
export const AUTHN_MARKER_RE =
  /\bIsAuthenticated\b|\blogin_required\b|\bLoginRequiredMixin\b|\bauthenticate_user!|\brequire_login\b|\brequireAuth\b|\bensureAuthenticated\b|\bisAuthenticated\b|\bprotectedProcedure\b|\bJwtAuthGuard\b|\bAuthGuard\b|\bget_current_user\b|\bcurrent_active_user\b|\bgetServerSession\b|\bwithAuth\b/

/** REST mutation verb route (never a multiplexed `#op` key). */
const REST_MUTATION_ROUTE_RE = /^(?:POST|PUT|PATCH|DELETE)\s+\/[^\s#]*$/i
/** Multiplexed mutation transports: GraphQL mutation field, tRPC POST procedure, Next.js Server Action id. */
const isMultiplexedMutationHint = (hint: string): boolean =>
  hint.includes('#gql:mutation:') ||
  hint.startsWith('POST /api/trpc/') ||
  hint.includes('#next-action:')
/**
 * A unit mutates by STRUCTURE only: an AST role-defining write, a `'use server'` action (POST-only RPC), a multiplexed
 * mutation key, or a REST mutation method on its route. Handler-name substrings never decide (`getPosts`, `getAssets`).
 */
export const isMutation = (
  u: Pick<Unit, 'mutatesRole' | 'isServerAction' | 'routeHint'>,
): boolean =>
  u.mutatesRole ||
  u.isServerAction ||
  isMultiplexedMutationHint(u.routeHint ?? '') ||
  REST_MUTATION_ROUTE_RE.test(u.routeHint ?? '')
/** Structural verb of a unit from its transport (REST method, `#gql:` kind) and role writes; unknown transport => `manage`. */
export const verbOf = (u: Pick<Unit, 'mutatesRole' | 'isServerAction' | 'routeHint'>): string => {
  const method = /^([A-Za-z]+)\s/.exec(u.routeHint ?? '')?.[1]?.toUpperCase()
  if (u.mutatesRole) return 'update'
  if ((u.routeHint ?? '').includes('#gql:query:') || method === 'GET' || method === 'HEAD')
    return 'read'
  if (!isMutation(u)) return 'manage'
  if (method === 'DELETE') return 'delete'
  if (method === 'PUT' || method === 'PATCH') return 'update'
  return method === 'POST' && REST_MUTATION_ROUTE_RE.test(u.routeHint ?? '') ? 'create' : 'manage'
}
export const scopeOf = (text: string, roles: readonly string[]): PolicyScope =>
  roles.includes('superadmin') ||
  /superuser|super_?admin|is_staff|site_?admin|instance_?admin|sysadmin/i.test(text)
    ? 'global'
    : /org|team|workspace|tenant|member|project|account/i.test(text)
      ? 'tenant'
      : 'unknown'

/**
 * Laravel `Gate::define('ability', <callback>)` registrations -> `[ability, callback source]`. From the IR the callback is
 * the whole argument span (no length cap); the line grammar (no syntax index) reads up to the first `})`.
 */
export function gateDefinitions(
  text: string,
  sf: ParsedSyntaxFile | null,
): Array<readonly [string, string]> {
  if (!sf)
    return [...text.matchAll(/Gate::define\(\s*['"]([\w-]+)['"]([\s\S]*?)\}\s*\)/g)].map(
      m => [m[1]!, m[2]!] as const,
    )
  const out: Array<readonly [string, string]> = []
  const expr = (e: Expr): void => {
    const [name, ...rest] =
      e.kind === 'call' && isStaticCall(e.callee, 'Gate', 'define') ? e.args : []
    if (name?.value.kind !== 'string' || !rest.length) return
    out.push([name.value.value, text.slice(rest[0]!.span.startOffset, rest.at(-1)!.span.endOffset)])
  }
  for (const d of sf.decls) walkDecl(d, { expr, decl: () => undefined })
  walkStmts(sf.topLevel, { expr, decl: () => undefined })
  return out
}
export const KEEP_WITHOUT_ROLES: ReadonlySet<PolicyGuardKind> = new Set([
  'permission_decorator',
  'permission_class',
  'policy_authorize',
  'ability_check',
  'middleware',
])
/** Authz / deny signal grammar. Only an OPAQUE one (uninterpretable, or >= admin tier) suppresses a lead; see {@link opaqueDeny}. */
export const DENY_SIGNAL_RE =
  /(?<!un)authori[sz]e|permission|forbidden|access_?denied|accessdenied|permission_?denied|statusforbidden|\b403\b|policy|ability|\bcan\?|abort\(/i
/** A deny signal survives once AST-classified weak (authn / member-tier) gates are excised; non-TS stays conservative. */
export const opaqueDeny = (body: string, lang: PolicyLanguage): boolean =>
  DENY_SIGNAL_RE.test(body) &&
  (lang !== 'typescript' || DENY_SIGNAL_RE.test(residualDenyText(body, ROLE_LADDER)))
