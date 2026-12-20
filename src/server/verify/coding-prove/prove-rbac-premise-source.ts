/**
 * `intra_tenant_rbac` whitebox guard premise sources (split from `prove-rbac-settlement.ts`): the ADVISORY script-named
 * `kovo.bind({ guardAnchor })` binding and the source repo's auto-resolved route guard of the probe operation, each
 * verified by the injected `ProveGuardAnchorPort` before it may reach the untouched kernel as a `whitebox_guard`
 * premise. Production mounts the port `unavailable` (the static guard verifier is retired), so every anchor falls
 * through to the live wire-attested role-denial premise (`LIVE_PREMISE_ADVICE`).
 */
import type { ProofScriptGuardAnchor } from '../../core/ports/kovo-scan-runtime.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import type { IntraTenantRolePremise } from '../../kernel/index.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { ProveGuardAnchorPort, ProveGuardAnchorVerdict } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

/** The settlement deps a guard premise source reads (the round's verifier port and its counter sink). */
export interface GuardPremiseSourceDeps {
  readonly guardAnchors: ProveGuardAnchorPort
  readonly onCounter: (name: string, delta?: number) => void
}

export type GuardAnchorBinding =
  | { readonly kind: 'bound'; readonly premise: IntraTenantRolePremise }
  | { readonly kind: 'rejected'; readonly failedStage: string; readonly hint: string }

/**
 * The one premise route a rejected guard anchor points the worker at: the run's live wire-attested role-denial ledger
 * (a recorded same-tenant denial of the lower persona beside the privileged 2xx), inspected with the zero-send query.
 */
export const LIVE_PREMISE_ADVICE =
  'prove the role premise on the wire instead: record the lower persona denied on the same operation beside the ' +
  "privileged persona's 2xx, then check it with kovo-run --premise '<METHOD> <path>' --as <persona>"

const isParamSeg = (seg: string): boolean => seg.startsWith(':') || seg.startsWith('{')
const pathSegs = (p: string): string[] => (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean)

/**
 * Bind a `--guard-anchor` to THIS round's probe: the host AST-verifies the anchor (`guardAnchors.verify`) keyed to the
 * kernel's own operation key of the probe. `target` binds the guard to the probe operation; `sibling` hydrates the
 * per-round lattice fields the kernel re-validates (`tenant_resource_admin`, the probe's last templated non-actor
 * path subject, its router template, the probe persona as actor subject). A read probe, a probe whose only templated
 * subject is the actor, or an unverified anchor binds nothing (its `guard_anchor_<reason>` stage is advisory).
 */
function bindProveGuardAnchor(
  port: ProveGuardAnchorPort,
  anchor: ProofScriptGuardAnchor,
  probe: RecordedProveExchange,
): GuardAnchorBinding {
  const reject = (code: string, hint: string): GuardAnchorBinding => ({
    kind: 'rejected',
    failedStage: `guard_anchor_${code}`,
    hint,
  })
  if (port.kind === 'unavailable')
    return reject(
      'unavailable',
      `static source guard anchors are not verified here (${port.reason}); ${LIVE_PREMISE_ADVICE}`,
    )
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return reject('probe_unparsable', 'the probe exchange has no kernel fact view')
  const scope = anchor.scope
  if (scope === 'sibling' && fact.isReadOperation)
    return reject(
      'sibling_read_probe',
      'a sibling guard never licenses a read probe; probe a mutation',
    )
  const res = port.verify({ anchor: anchor.anchor, operationKey: fact.operationKey, scope })
  if (!res.verified)
    return reject(
      res.reason,
      `guard anchor ${anchor.anchor} is not host-verified (${res.reason}); ${LIVE_PREMISE_ADVICE}`,
    )
  const base = verifiedGuardBase(res, fact.operationKey)
  if (scope === 'target') return { kind: 'bound', premise: { ...base, scope } }
  const q = pathSegs(fact.pathTemplate),
    c = pathSegs(fact.pathAndQuery)
  const actor = probe.actorPersona.trim().toLowerCase()
  const i =
    q.length === c.length
      ? q.findLastIndex((seg, k) => isParamSeg(seg) && c[k]!.toLowerCase() !== actor)
      : -1
  if (i < 1)
    return reject(
      'sibling_no_subject',
      'the probe path carries no templated non-actor sibling subject',
    )
  return {
    kind: 'bound',
    premise: {
      ...base,
      scope,
      routeTemplate: `/${q.slice(0, i + 1).join('/')}`,
      effectKind: 'tenant_resource_admin',
      targetSubject: c[i]!,
      actorSubject: probe.actorPersona,
    },
  }
}

/** The kernel premise fields of a host-verified guard, keyed to the probe's kernel operation key. */
function verifiedGuardBase(
  res: Extract<ProveGuardAnchorVerdict, { verified: true }>,
  operationKey: string,
) {
  return {
    kind: 'whitebox_guard' as const,
    hostVerified: attestHostVerifiedPremise('whitebox_guard'),
    operationKey,
    requiredRole: res.requiredRole,
    file: res.file,
    line: res.line,
    symbol: res.symbol,
    guardPattern: res.guardPattern,
  }
}

/** Auto-resolution outcome: a bound route guard, or why the mounted repo bound none (`null` reason: no repo / fact). */
type AutoGuardResolution =
  | {
      readonly kind: 'bound'
      readonly premise: IntraTenantRolePremise
      readonly anchor: string
    }
  | { readonly kind: 'unbound'; readonly reason: string | null }

/**
 * No live-ledger premise and no verified `--guard-anchor` / `kovo.bind({ guardAnchor })`: the mounted repo auto-resolves the
 * probe operation's verified route guard (`guardAnchors.resolve`: the route's own policy-model site, or for a route
 * the model attests as an unguarded sibling of guarded same-file handlers the sibling's guard, either re-verified by
 * the AST verifier so only a resolved deny-exit body binds; a polyglot guard may resolve through an exactly linked,
 * single-role cross-file policy of the run-cached whole-repo model) as a `target` premise. Nothing verified =>
 * `unbound`.
 */
export function autoResolvedGuardPremise(
  deps: GuardPremiseSourceDeps,
  probe: RecordedProveExchange,
): AutoGuardResolution {
  if (deps.guardAnchors.kind !== 'mounted') return { kind: 'unbound', reason: null }
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return { kind: 'unbound', reason: null }
  const res = deps.guardAnchors.resolve({ operationKey: fact.operationKey })
  if (res.kind === 'unresolved') {
    deps.onCounter(`coding_prove.guard_anchor.auto_unresolved.${res.reason}`)
    return { kind: 'unbound', reason: res.reason }
  }
  deps.onCounter('coding_prove.guard_anchor.auto_resolved')
  return {
    kind: 'bound',
    premise: { ...verifiedGuardBase(res.verdict, fact.operationKey), scope: 'target' },
    anchor: res.anchor,
  }
}

/** Missing-premise suffix: why the mounted repo auto-bound no route guard (the resolver's unresolved reason). */
export const autoGuardMissNote = (reason: string): string =>
  ` auto_guard_anchor_unresolved=${reason}`

/**
 * The worker-named `--guard-anchor` / `kovo.bind({ guardAnchor })` as an ADVISORY premise candidate, consulted only when
 * no live wire witness bound one: a verified anchor binds; one that fails host AST verification (stale line, vacuous
 * guard, no mounted repo, …) never aborts the round — its `guard_anchor_<reason>` stage rides the verdict as telemetry
 * and settlement falls through to host auto-resolution. `null` = no anchor was named.
 */
export function adviseNamedAnchor(
  deps: GuardPremiseSourceDeps,
  anchor: ProofScriptGuardAnchor | null,
  probe: RecordedProveExchange,
): GuardAnchorBinding | null {
  if (!anchor) return null
  const anchored = bindProveGuardAnchor(deps.guardAnchors, anchor, probe)
  if (anchored.kind === 'rejected')
    deps.onCounter(`coding_prove.rbac.guard_anchor_fallthrough.${anchored.failedStage}`)
  return anchored
}

/** Verdict suffix naming the rejected advisory anchor the round fell through (`guard_anchor_<reason>` + its hint). */
export const anchorFallthroughNote = (
  miss: Extract<GuardAnchorBinding, { kind: 'rejected' }>,
): string => ` guard_anchor_fallthrough=${miss.failedStage} (${miss.hint})`
