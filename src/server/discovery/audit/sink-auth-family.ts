/**
 * `missing_authentication` (CWE-306) family of the SinkHypothesisCompiler (split from `sink-hypothesis-compiler.ts`).
 *
 * A mutating REST entrypoint binds when it carries NO identity evidence: every route / mount guard label is
 * non-identity plumbing (`nonIdentityGuardLabels`: validators, CSRF / rate-limit / upload middleware, built-in framework
 * plumbing, AST-verified passthrough middleware) and no deny gate sits in the handler or its first hop (tier `public`).
 * Where the middleware chain is fully visible (a proven Express / Fastify / Hono record) that alone binds; where a global
 * layer can be invisible (Next.js middleware, Nest global guards, polyglot filter chains / base controllers) it binds
 * only when at least half of the same framework's sibling mutations DO carry identity evidence (sibling divergence).
 *
 * Path words never decide anything: an intentionally public intake route binds like any other open mutation and the
 * live verifier settles it. Each hypothesis carries the route's request shape (validator schema fields, multipart file
 * fields, CSRF `Origin` requirement).
 */
import type { RouteGuardIRRecord } from '../route-ir/types.ts'
import * as cg from './sink-callgraph-binder.ts'
import { nonIdentityGuardLabels, type RequestShapeHints } from './sink-entry-index.ts'
import * as ps from './sink-polyglot-scope.ts'

/** Structural view of a compiler entrypoint the auth family reads. */
export interface AuthEntry {
  readonly rec: RouteGuardIRRecord
  readonly kind: string
  readonly name: string
  readonly inputKeys: readonly string[]
  readonly mutation: boolean
  readonly tier: cg.PrivilegeTier
  readonly shape?: RequestShapeHints
}
/** Optional request-shaping fields a `missing_authentication` hypothesis carries. */
export interface AuthHypothesisExtra {
  readonly requestShapeHint?: string
}
export type AuthEmit = (
  k: 'missing_authentication',
  at: { readonly file: string; readonly depth: number },
  line: number,
  unbound: readonly string[],
  why: string,
  extra?: AuthHypothesisExtra,
) => void

/** Frameworks whose whole middleware chain (app / mount / route `use`) is visible in the route IR. */
const VISIBLE_CHAIN: ReadonlySet<string> = new Set(['express', 'fastify', 'hono'])
/** Polyglot frameworks declaring routes in a table apart from the handler (`routes.rb`, `routes/web.php`, `urls.py`). */
const ROUTE_TABLE: ReadonlySet<string> = new Set(['rails', 'laravel', 'django'])

/**
 * Bind `missing_authentication` over the compiled entrypoints. `tierOf(e, labels)` re-derives an entry's tier from its
 * identity guard labels alone (the compiler's `entryTier`); `mk(e)` is the entry's emitter.
 */
export function authFamily<E extends AuthEntry>(
  entries: readonly E[],
  g: cg.SinkCallGraph,
  tierOf: (e: E, labels: readonly string[]) => cg.PrivilegeTier,
  mk: (e: E) => AuthEmit,
): void {
  // Identity-open verdict per REST mutation (only mutations bind or count toward sibling divergence).
  const open = new Map<E, boolean>()
  for (const e of entries) {
    if (!e.mutation || (e.kind !== 'http' && e.kind !== 'polyglot_controller')) continue
    if (e.kind === 'polyglot_controller') {
      // A route-table verb whose controller action never resolved has an unknown guard lineage: no evidence either way.
      if (!e.rec.handler && ROUTE_TABLE.has(e.rec.framework)) continue
      if (
        e.rec.framework === 'django' &&
        ps.drfDefaultAuth(g.files) &&
        !ps.optsOutOfAuth(e.rec, g.files)
      )
        continue
    }
    // One identity verdict for every language: non-identity plumbing stripped, tier re-derived; an explicit opt-out
    // visible in the handler source is open whatever labels the chain carries.
    const plumbing = nonIdentityGuardLabels(g, e.rec)
    const labels = e.rec.guardChain.filter(l => !plumbing.has(l))
    const tier = labels.length === e.rec.guardChain.length ? e.tier : tierOf(e, labels)
    open.set(e, tier === 'public' || ps.optsOutOfAuth(e.rec, g.files))
  }
  for (const [e, isOpen] of open) {
    if (!isOpen) continue
    const sibs = [...open].filter(([s]) => s !== e && s.rec.framework === e.rec.framework)
    const guarded = sibs.filter(([, o]) => !o).length
    // Only a proven record (every path piece and mount edge bound in the AST) shows its WHOLE chain.
    const visible =
      (VISIBLE_CHAIN.has(e.rec.framework) && e.rec.provenance === 'proven') ||
      ps.optsOutOfAuth(e.rec, g.files)
    if (!visible && (guarded === 0 || guarded * 2 < sibs.length)) continue
    const why = visible
      ? `${e.rec.method} ${e.name} mutates state with no authentication middleware or identity check`
      : `${e.rec.method} ${e.name} carries no identity guard while ${guarded}/${sibs.length} sibling mutation(s) do`
    const at = e.rec.handler ?? { file: e.rec.sourceFile, line: e.rec.line }
    const names = [
      ...(e.inputKeys.length ? e.inputKeys : e.rec.paramSlots.map(p => p.name)),
      ...(e.shape?.fields ?? []),
    ]
    const extra: AuthHypothesisExtra = e.shape?.hint ? { requestShapeHint: e.shape.hint } : {}
    mk(e)('missing_authentication', { file: at.file, depth: 0 }, at.line, names, why, extra)
  }
}
