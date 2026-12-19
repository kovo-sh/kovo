/**
 * C61 capability anchor (c68 W1-C61-IR): binds proven single-deny-exit capability guards
 * (`syntax/capability-guard-facts.ts`) to route-bound handler units of the policy model, as explicit
 * `RouteGuardBinding`s the extractor folds in as opaque capability guards.
 *
 * Every binding is verified against the route table the extractor already resolved, never against a name alone:
 *
 *   - Go `Use(...)` / `With(...)` / group middleware `G("tok")`: the shared Go route table (`collectGoRouteTable`)
 *     carries the middleware label to each registration; the registration binds the ONE unit named by its handler
 *     symbol whose route hint is exactly the registration's `METHOD /path`. The table shows the literal only when the
 *     middleware is a verified in-repo gate (`goWrapperGates`), and `G`'s definitions must also prove the shape;
 *   - Python decorators `@G("tok")` (in-repo decorator-factory definitions proving the shape) and Spring
 *     `@PreAuthorize("hasAuthority('tok')")` (declarative single-call expression) on the ONE route-bound unit of that file / name;
 *   - TS / JS handler entry `if (!x.accessor) <deny>` (`ts-capability-guard-adapter.ts`, residual debt bridge).
 *
 * Rails `before_action` is not bound yet: the Ruby lowering keeps class-body calls opaque (no IR to verify), so it
 * confers nothing (fail closed). Tokens the caller's role vocabulary already reads are left to the vocabulary path.
 */
import type { RepoSourceFile } from './data-access-obligations.ts'
import { permissionToken } from './cam-guard-role-operands.ts'
import { collectGoRouteTable } from './policy-go-routes.ts'
import type { PolicySyntaxOf } from './policy-model-types.ts'
import { tsEntryCapabilityApplications } from './ts-capability-guard-adapter.ts'
import {
  annotationCapabilityApplications,
  capabilityTokenParam,
  functionDeclsNamed,
  soleLiteralArgToken,
  type SingleDenyExitCapabilityFact,
} from '../syntax/capability-guard-facts.ts'

/** How a capability guard reaches its handler, with the policy guard kind it folds in as. */
const VIA_KIND = {
  route_middleware: 'middleware',
  decorator: 'permission_decorator',
  declarative_annotation: 'permission_decorator',
  entry_accessor: 'role_call',
} as const
export type CapabilityBindingVia = keyof typeof VIA_KIND

/** One verified `route -> handler` capability binding. */
export interface RouteGuardBinding {
  /** `METHOD /path` the route table resolved for the handler. */
  readonly route: string
  readonly via: CapabilityBindingVia
  readonly guardKind: (typeof VIA_KIND)[CapabilityBindingVia]
  /** Folded opaque token (`permissionToken`), the guard's role label. */
  readonly role: string
  readonly fact: SingleDenyExitCapabilityFact
}

/** The route-bound unit shape the anchor reads (`Unit`, structurally). */
export interface CapabilityAnchorUnit {
  readonly name: string
  readonly lang: string
  readonly file: string
  readonly start: number
  readonly cls?: string
  readonly handlerLike: boolean
  routeHint?: string
}

/**
 * Framework annotations evaluated before handler entry whose one argument is the guard expression, mapped to the
 * expression's capability predicates (grammar only). Spring role predicates (`hasRole` / `hasAnyRole`) are absent:
 * they name roles, which the role vocabulary path (`springExpressionRoles`) owns, member-level roles included.
 */
const DECLARATIVE_ANNOTATIONS: Readonly<Record<string, ReadonlyMap<string, ReadonlySet<string>>>> =
  {
    // @syntactic-regex: Spring method-security grammar (annotation name + SpEL capability functions)
    '.java': new Map([['PreAuthorize', new Set(['hasAuthority', 'hasPermission'])]]),
  }
const never = (): boolean => false

/** Verified capability bindings per route-bound handler unit (`vocabularyRole`: tokens the role vocabulary owns). */
export function capabilityRouteGuardBindings<U extends CapabilityAnchorUnit>(
  units: readonly U[],
  files: readonly RepoSourceFile[],
  syntaxOf: PolicySyntaxOf,
  vocabularyRole: (token: string) => boolean,
): Map<U, RouteGuardBinding[]> {
  const out = new Map<U, RouteGuardBinding[]>()
  const routed = units.filter(u => u.handlerLike && u.routeHint !== undefined)
  if (!routed.length) return out
  const slots = new Map<string, number | null>()
  /** Token slot of the in-repo definitions of `name` among `ext` files (every one must prove the shape). */
  const tokenParamOf = (ext: string, name: string): number | null => {
    const key = `${ext}:${name}`
    if (slots.has(key)) return slots.get(key)!
    const defs = files
      .filter(f => f.ext === ext && f.text.includes(name))
      .flatMap(f => {
        const sf = syntaxOf(f)
        return sf === null ? [] : functionDeclsNamed(sf, name).map(decl => ({ decl, text: f.text }))
      })
    const slot = capabilityTokenParam(defs, never)
    slots.set(key, slot)
    return slot
  }
  const bind = (u: U, via: CapabilityBindingVia, fact: SingleDenyExitCapabilityFact): void => {
    const role = permissionToken(fact.token)
    if (role === undefined || vocabularyRole(role) || u.routeHint === undefined) return
    const b: RouteGuardBinding = { route: u.routeHint, via, guardKind: VIA_KIND[via], role, fact }
    out.set(u, [...(out.get(u) ?? []), b])
  }
  const sole = (hits: readonly U[]): U | undefined => (hits.length === 1 ? hits[0] : undefined)

  // Go route middleware through the shared route table (labels: tokens of proven middleware factories).
  if (routed.some(u => u.lang === 'go')) {
    const guardOf = new Map<string, string>()
    const labels = (ids: readonly string[], argText: string): string[] => {
      const name = ids.at(-1),
        token = soleLiteralArgToken(argText)
      if (name === undefined || token === null || tokenParamOf('.go', name) !== 0) return []
      guardOf.set(token, name)
      return [token]
    }
    for (const b of collectGoRouteTable(files, syntaxOf, labels, never)) {
      if (!b.resolved || !b.roles.length) continue
      const u = sole(
        routed.filter(
          x => x.lang === 'go' && x.name === b.symbol && x.routeHint === `${b.method} ${b.path}`,
        ),
      )
      for (const token of u === undefined ? [] : b.roles) {
        const guard = guardOf.get(token) ?? token
        bind(u!, 'route_middleware', {
          kind: 'single_deny_exit_capability',
          guard,
          token,
          file: b.file,
          line: b.line,
        })
      }
    }
  }
  // Decorators / annotations on route-bound handler declarations.
  for (const f of files) {
    if ((f.ext !== '.py' && f.ext !== '.java') || !routed.some(u => u.file === f.rel)) continue
    const declarative = DECLARATIVE_ANNOTATIONS[f.ext] ?? new Map<string, ReadonlySet<string>>()
    // Java binds only declaratively: no capability predicate in the text, nothing to prove (Java stays on the
    // line grammar, so this keeps it from an extra lowering per run).
    if (
      f.ext === '.java' &&
      ![...declarative.values()].some(ps => [...ps].some(p => f.text.includes(p)))
    )
      continue
    const sf = syntaxOf(f)
    if (sf === null) continue
    const apps = annotationCapabilityApplications(sf, {
      tokenParamOf: n => (declarative.has(n) ? null : tokenParamOf(f.ext, n)),
      declarativePredicates: n => declarative.get(n) ?? null,
    })
    for (const a of apps) {
      const u = sole(
        routed.filter(x => x.file === f.rel && x.name === a.handler && (x.cls ?? null) === a.cls),
      )
      if (u !== undefined)
        bind(u, declarative.has(a.fact.guard) ? 'declarative_annotation' : 'decorator', a.fact)
    }
  }
  // TS / JS handler-entry accessor guards (residual debt bridge).
  const tsUnits = routed.filter(u => u.lang === 'typescript')
  for (const [u, a] of tsEntryCapabilityApplications(tsUnits, files))
    bind(u, 'entry_accessor', a.fact)
  return out
}
