/**
 * Route binding for `file:line` role-guard anchors (`layer: discovery`): whether an anchored handler / statement serves
 * the probed operation key (split from `cam-guard-anchor-verifier.ts`).
 */
import type { RepoPolicyContext } from './cam-guard-polyglot-linkage.ts'
import type { Handler } from './cam-guard-ts-handlers.ts'
import { sameOperation } from './sibling-role-attestation.ts'

/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP: the anchored handler must BE the probed operation's own registration, so a bare
 * middleware / helper definition (or another route's handler) never lends its guard to an open route. A router
 * registration binds through its own literal `METHOD path` (a mount-prefixed or dynamic path binds nothing: fail
 * closed); any other handler shape binds only when the policy model routes a guard rule of that same handler (same
 * file, symbol and span) to the operation. Both compare through the shared `sameOperation` key shape.
 */
export function handlerServesOperation(
  h: Handler,
  relPath: string,
  opKey: string,
  policy: () => RepoPolicyContext,
): boolean {
  if (h.route) {
    // @syntactic-regex: Leading method token in an operation key.
    const method = h.route.method === 'ALL' ? (/^(\S+)\s/.exec(opKey)?.[1] ?? '') : h.route.method
    return declaredRouteServes(`${method} ${h.route.path}`, opKey)
  }
  const name = h.symbol.split('.').at(-1)
  return policy().model.rules.some(
    r =>
      r.file === relPath &&
      r.enclosingSymbol === name &&
      r.line >= h.start &&
      r.line <= h.end &&
      r.routeHint !== undefined &&
      declaredRouteServes(r.routeHint, opKey),
  )
}

/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP (polyglot): a non-PHP `target` guard never lends itself to another operation. A
 * hit a routed controller chain bound (policy method) passes; a handler the policy model routes (same file and symbol:
 * a guard rule, missing-guard or guard-level lead) binds only an operation one of its routes serves; a handler the model
 * routes nowhere binds nothing the model routes elsewhere (a role premise, a routed rule / lead or an unguarded
 * operation of another handler serving the key). Vetoes only: a handler with no route evidence keeps its explicit binding.
 */
export function polyglotHandlerServes(
  model: RepoPolicyContext['model'],
  relPath: string,
  hit: { readonly symbol: string; readonly chained: boolean },
  opKey: string,
): boolean {
  if (hit.chained) return true
  const serves = (h: string): boolean => routeHintServes(h, opKey)
  const routed = [...model.rules, ...model.missingGuardLeads, ...model.guardLevelLeads]
  const own = routed.filter(x => x.file === relPath && x.enclosingSymbol === hit.symbol)
  const hints = own.flatMap(x => (x.routeHint === undefined ? [] : [x.routeHint]))
  if (hints.length > 0) return hints.some(serves)
  const elsewhere = [
    ...routed
      .filter(x => !own.includes(x))
      .flatMap(x => (x.routeHint === undefined ? [] : [x.routeHint])),
    ...model.rolePremises
      .filter(p => p.file !== relPath || !own.some(x => x.line === p.line))
      .map(p => p.operationHint),
    ...(model.unguardedOperations ?? []),
  ]
  return !elsewhere.some(serves)
}

/**
 * The policy model routes the statement at `relPath:line` to the probed operation: its producer emitted a
 * `whitebox_guard_premise` anchored at that statement (the route table resolved its group prefix) for that operation.
 */
export function modelRoutesStatement(
  ctx: RepoPolicyContext,
  relPath: string,
  line: number,
  opKey: string,
): boolean {
  return ctx.model.rolePremises.some(
    p =>
      p.kind === 'whitebox_guard_premise' &&
      p.file === relPath &&
      p.line === line &&
      declaredRouteServes(p.operationHint, opKey),
  )
}
/** {@link declaredRouteServes} where an `ANY` / `ALL` hint method is a wildcard for the probed method. */
export function routeHintServes(hint: string, opKey: string): boolean {
  // @syntactic-regex: Leading method token in an operation key.
  const method = /^(\S+)\s/.exec(opKey)?.[1] ?? ''
  // @syntactic-regex: ANY and ALL are method wildcards in route hints.
  return declaredRouteServes(hint.replace(/^(?:ANY|ALL)(?=\s)/i, method), opKey)
}
// @syntactic-regex: Single-segment placeholders in route templates.
const PARAM_SEG_RE = /^(?::\w+|\{[^}/]+\}|<[^>/]+>|\[[^\]/]+\])$/
/**
 * A declared route hint serves the probed operation key: the shared `sameOperation` shape, or the same method with a
 * segment-for-segment match where a declared parameter segment matches exactly one concrete wire segment and every
 * literal segment is equal (a templated wire segment matches only a declared parameter).
 */
function declaredRouteServes(hint: string, opKey: string): boolean {
  if (sameOperation(hint, opKey)) return true
  // @syntactic-regex: METHOD and absolute path in a declared route hint.
  const d = /^([A-Za-z]+)\s+(\/[^\s#?]*)$/.exec(hint.trim()),
    // @syntactic-regex: METHOD and absolute path in a probed operation key.
    k = /^([A-Za-z]+)\s+(\/[^\s#?]*)$/.exec(opKey.trim())
  if (!d || !k || d[1]!.toUpperCase() !== k[1]!.toUpperCase()) return false
  const ds = d[2]!.split('/').filter(Boolean),
    ks = k[2]!.split('/').filter(Boolean)
  return (
    ds.length === ks.length &&
    ds.every((seg, i) =>
      PARAM_SEG_RE.test(seg) ? true : !PARAM_SEG_RE.test(ks[i]!) && seg === ks[i],
    )
  )
}
