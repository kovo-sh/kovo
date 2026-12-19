/**
 * C25 host-verified role premise resolution (`resolveVerifiedRolePremise`).
 *
 * Deterministically resolves — from the extracted AST policy model, never from LLM text and with no app-specific
 * keyword lists — the least privileged role a host-verified premise requires for a canonical operation.
 *
 * The premise type mirrors the kernel `IntraTenantRolePremise` members structurally (the `discovery` layer may not
 * import `kernel`). A sibling-handler premise counts only when a verified white-box guard on a different handler of the
 * same resource (same file, or for an admin-or-higher floor the same router directory) attests it.
 * Multiplexed transports key every operation on its own id (GraphQL field, tRPC procedure, Next.js Server Action), so a
 * weakly guarded mutation instead resolves against >= 2 admin-or-higher guarded mutations (one, for an action module's
 * lone weak mutation) of the same resolver (resource stem or single resolver class), tRPC router, or `'use server'` action
 * module (`multiplexedSiblings`). That group is the resource-level policy, so it binds as a kernel `scope: 'target'`
 * white-box guard at the probed mutation's handler (a multiplexed mount carries no path subject a sibling lattice premise
 * could bind).
 */
import { basename, dirname } from 'node:path'
import {
  privRoles,
  rankRoles,
  ROLE_RANK,
  siblingGroupScopeOf,
  type ExtractedRolePremise,
  type GuardLevelLead,
  type PolicyModel,
} from './policy-model-extractor.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
import {
  READ_OPERATION_KEY_RE as READ_KEY_RE,
  slotResolvedRouteKey,
} from './sibling-premise-eligibility.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'

/** Structural mirror of the kernel `IntraTenantRolePremise` members this attestation can emit. */
export type AttestedRolePremise =
  | {
      readonly kind: 'role_defining_mutation'
      readonly hostVerified: true
      readonly operationKey: string
      readonly requiredRole: string
      readonly effectKind: 'role_change'
      readonly changedField: string
    }
  | {
      readonly kind: 'whitebox_guard'
      readonly hostVerified: true
      readonly operationKey: string
      readonly requiredRole: string
      readonly scope: 'sibling' | 'target'
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly guardPattern: string
    }

/**
 * tRPC procedure refs name one procedure regardless of transport verb: a query may be cited as `POST` (method
 * override / batch link) or as the bare `/api/trpc/<router>.<proc>` path, so the procedure path alone identifies it.
 */
const trpcPath = (s: string): string | undefined => {
  // @syntactic-regex: tRPC procedure path with an optional GET or POST prefix.
  const m = /^(?:(?:GET|POST)\s+)?(\/api\/trpc\/[\w$.-]+)$/i.exec(s.trim())
  return m?.[1]
}
const sameTrpcProcedure = (hint: string | undefined, ref: string): boolean => {
  const h = hint ? trpcPath(hint) : undefined
  return h !== undefined && h === trpcPath(ref)
}
/** Canonical ladder rank; an absent role or an opaque capability token is unranked (never admin-or-higher). */
const rankOf = (role: string | undefined): number => {
  const i = role === undefined ? -1 : ROLE_RANK.indexOf(role)
  return i < 0 ? ROLE_RANK.length : i
}

/** A host-verified role premise guarding one canonical operation (white-box guard, attested sibling, or schema annotation). */
export interface VerifiedRolePremise {
  readonly operationKey: string
  /** Least privileged role every premise bound to the operation still requires (conservative lower bound). */
  readonly requiredRole: string
  readonly kind: 'whitebox_guard_premise' | 'sibling_handler_premise' | 'schema_role_annotation'
  readonly resource: string
  readonly file: string
  readonly line: number
  readonly evidenceSummary: string
  /** Kernel-bindable host guard premise (multiplexed sibling group only; keyed on the canonical operation). */
  readonly kernelPremise?: AttestedRolePremise
}
/**
 * Path-parameter-agnostic shape of a canonical key (`:id`, `{id}`, `<id>`, `[id]` segments collapse to `:id`). A GraphQL
 * operation is identified by its method and `#gql:` opId alone: the extractor's transport path is the universal default,
 * never the deployed mount, so the opId binds on any GraphQL transport endpoint (a bare path never matches an opId).
 * A Next.js Server Action is likewise identified by its `#next-action:` id on any page it is posted from (the Phase-0
 * pairing page `/` or a concrete dynamic page), mirroring the live verifier's next-action probe binding.
 */
const keyShape = (key: string): string =>
  key
    .replace(
      // @syntactic-regex: Collapse route template placeholders to one segment spelling.
      /\/(?::\w+|\{[^}/]+\}|<[^>/]+>|\[[^\]/]+\])(?=\/|#|$)/g,
      '/:id',
    )
    .replace(
      // @syntactic-regex: Strip the transport path before a GraphQL or Server Action suffix.
      /^(\S+ )\/[^\s#]*(?=#(?:gql|next-action):)/,
      '$1',
    )
    .replace(
      // @syntactic-regex: Lowercase the Server Action ID in an operation-key suffix.
      /#next-action:([\w-]+)$/,
      (_, id: string) => `#next-action:${id.toLowerCase()}`,
    )
/** Server Action id of a key / ref (`POST /p#next-action:<id>`, `/#next-action:<id>`, bare `next-action:<id>`). */
const nextActionId = (s: string): string | undefined =>
  // @syntactic-regex: Server Action ID in a bare ref or operation-key fragment.
  /(?:^|#)next-action:([\w-]+)$/.exec(s.trim())?.[1]?.toLowerCase()
/** True when a role-premise operation hint names the canonical operation `key` (path-parameter / transport agnostic). */
export const sameOperation = (hint: string, key: string): boolean =>
  keyShape(canonicalRoleOperationKey(hint)) === keyShape(key) ||
  sameTrpcProcedure(hint, key) ||
  (nextActionId(hint) !== undefined && nextActionId(hint) === nextActionId(key))
/** Least privileged CANONICAL privileged role: the only input to rank ordering checks (`rankOf <= admin`). */
const rankedFloorOf = (roles: readonly string[]): string | undefined =>
  rankRoles(privRoles(roles)).at(-1)
/**
 * Role a premise requires: its canonical floor, else its first host-extracted opaque capability token (Go
 * `Use(F(pkg.Flag))` / gate `W(h, "perm")`, Java permission calls). The extractor emits such tokens only for
 * vocabulary-unguarded handlers and the anchor verifier re-derives them through the same structural checks, so they
 * are carried verbatim and compared by identity only (never ordered against any role). Canonical non-privileged
 * roles are never capabilities.
 */
const floorOf = (roles: readonly string[]): string | undefined =>
  rankedFloorOf(roles) ?? rankRoles(roles.filter(r => !ROLE_RANK.includes(r)))[0]
/** Least privileged floor of several premises: canonical floors rank; opaque tokens bind only when all agree. */
const leastFloor = (floors: readonly string[]): string | undefined =>
  floors.every(f => ROLE_RANK.includes(f))
    ? rankRoles(floors).at(-1)
    : new Set(floors).size === 1
      ? floors[0]
      : undefined

/**
 * Router-file / handler-file split: a guard premise anchored at a route registration statement (`g.file` holds the
 * route table) guards a handler implemented in the premise's handler file. It links ONLY through attested model facts:
 * the extractor's divergence lead for the sibling premise (`p`: its file, line, resource) names its guarded sibling
 * handlers, and a policy rule at the guard's exact anchor names one of them as its enclosing handler on the guard's
 * own operation. Only a FILE-scoped sibling group (`siblingGroupScopeOf`; a lead carries no class, so a TS lead under a
 * router directory is conservatively dir-scoped) implements every guarded sibling in the premise's own file; a
 * dir-scoped group's siblings live in other files and never link. Never by directory or name proximity alone; no
 * lead / rule => unlinked (fail closed).
 */
export function routerLinkedSiblingGuard(
  model: PremiseModel,
  g: ExtractedRolePremise,
  p: { readonly resource: string; readonly file: string; readonly line: number },
): boolean {
  if (g.kind !== 'whitebox_guard_premise' || g.resource !== p.resource) return false
  const named = new Set(
    (model.missingGuardLeads ?? [])
      .filter(
        l =>
          l.rolePremise.kind === 'sibling_handler_premise' &&
          l.rolePremise.resource === p.resource &&
          l.rolePremise.file === p.file &&
          l.rolePremise.line === p.line &&
          siblingGroupScopeOf(l.language, undefined, l.file) === l.file,
      )
      .flatMap(l => l.guardedSiblings),
  )
  return (model.rules ?? []).some(
    r =>
      r.file === g.file &&
      r.line === g.line &&
      named.has(r.enclosingSymbol) &&
      canonicalRoleOperationKey(r.routeHint ?? r.enclosingSymbol) === g.operationHint,
  )
}

/**
 * A `sibling_handler_premise` (the probed handler omits the guard its siblings enforce) counts only when the model
 * itself carries a verified white-box guard on a DIFFERENT handler of the same resource in the same file (or its
 * attested router registration: `routerLinkedSiblingGuard`; or, for an admin-or-higher canonical floor, the same router
 * directory) requiring at least the premise's floor role (an opaque capability floor: the same token). Never on a read.
 */
function attestedSibling(model: PremiseModel, p: ExtractedRolePremise, key: string): boolean {
  const floor = floorOf(p.requiredRoles)
  if (floor === undefined || READ_KEY_RE.test(key) || READ_KEY_RE.test(p.operationHint))
    return false
  const ranked = ROLE_RANK.includes(floor)
  const dir = dirname(p.file)
  return model.rolePremises.some(
    g =>
      g.kind === 'whitebox_guard_premise' &&
      g.resource === p.resource &&
      !sameOperation(g.operationHint, key) &&
      (g.file === p.file ||
        routerLinkedSiblingGuard(model, g, p) ||
        (ranked && dir !== '.' && dirname(g.file) === dir && rankOf(floor) <= rankOf('admin'))) &&
      (ranked
        ? rankOf(rankedFloorOf(g.requiredRoles)) <= rankOf(floor)
        : g.requiredRoles.includes(floor)),
  )
}

// @syntactic-regex: GraphQL mutation name in a canonical operation-key suffix.
const GQL_MUTATION_RE = /#gql:mutation:([\w$]+)$/
// @syntactic-regex: Prefixes of parameter segments in route templates (/:id, /{id}, /[id]).
const ROUTE_PARAM_RE = /\/[:{[]/
// @syntactic-regex: Capture the router and procedure in a canonical tRPC POST key.
const TRPC_PROC_RE = /^POST \/api\/trpc\/([\w$-]+(?:\.[\w$-]+)*)\.([\w$-]+)$/
/**
 * Admin-or-higher guarded sibling mutations a multiplexed group needs before it attests the weak target; ONE suffices
 * only for a `'use server'` action module whose lone weakly guarded mutation is the target (`loneWeakMutation`).
 */
const MULTIPLEXED_GROUP_MIN = 2
/** Resource stem of a resolver file (`workspace-member.resolver.ts` -> `workspacemember`). */
const fileStem = (file: string): string =>
  // @syntactic-regex: Keep ASCII alphanumerics when normalizing a resolver filename stem.
  (basename(file).split('.')[0] ?? '').toLowerCase().replace(/[^a-z0-9]/g, '')
/**
 * Model view the premise lookup reads: weak-guard leads are optional (absent => the multiplexed sibling fallback
 * fails closed); rule / lead route hints join the premise hints as the extracted route table for slot matching.
 */
type PremiseModel = Pick<PolicyModel, 'rolePremises'> &
  Partial<Pick<PolicyModel, 'guardLevelLeads' | 'rules' | 'missingGuardLeads'>>
/** Multiplexed transports: one endpoint, operations keyed by an id (GraphQL field, tRPC procedure, Server Action id). */
type MultiplexKind = 'gql' | 'trpc' | 'next-action'
interface MultiplexedSiblings {
  readonly kind: MultiplexKind
  readonly lead: GuardLevelLead
  /** Target operation id (GraphQL field, tRPC procedure, Server Action export). */
  readonly opId: string
  /** Group label: resolver stem / class resource, tRPC router path, or action module resource. */
  readonly group: string
  /** Least privileged role every counted sibling requires (admin-or-higher). */
  readonly floor: string
  readonly siblings: readonly { readonly premise: ExtractedRolePremise; readonly opId: string }[]
}
const GROUP_NOUN: Readonly<Record<MultiplexKind, string>> = {
  gql: 'resolver mutation',
  trpc: 'router procedure',
  'next-action': 'action module mutation',
}
const sameDirOf = (a: string, b: string): boolean => dirname(a) !== '.' && dirname(a) === dirname(b)

/** The weakly guarded (no / authn-only role guard), non-read lead the multiplexed `key` names. */
function weakLeadFor(
  model: PremiseModel,
  key: string,
  kind: MultiplexKind,
  opId: string,
): GuardLevelLead | undefined {
  const weak = (model.guardLevelLeads ?? []).filter(
    l =>
      l.sensitivity !== 'privileged_read' &&
      (l.guardStrengthTier === 'none' || l.guardStrengthTier === 'authn_only'),
  )
  const byHint = weak.find(l => l.routeHint !== undefined && sameOperation(l.routeHint, key))
  if (byHint || kind !== 'gql') return byHint
  // NestJS resolver leads may carry no route hint: bind those by their exact resolver symbol, only when unambiguous.
  const bySymbol = weak.filter(
    l => l.routeHint === undefined && l.enclosingSymbol.toLowerCase() === opId.toLowerCase(),
  )
  return bySymbol.length === 1 ? bySymbol[0] : undefined
}

/**
 * Is `p` an admin-or-higher guarded sibling MUTATION of the target's multiplexed group? GraphQL: same resolver file and
 * either the resolver's resource stem on both ops or a single-class resolver file. tRPC: same router path in the same
 * router file / dir. Server Actions: same `'use server'` module (or its resource dir), a non-read rule-backed handler.
 */
function groupSiblingOpId(
  model: PremiseModel,
  g: {
    readonly kind: MultiplexKind
    readonly lead: GuardLevelLead
    readonly opId: string
    readonly router?: string
  },
  p: ExtractedRolePremise,
): string | undefined {
  if (
    p.kind === 'sibling_handler_premise' ||
    rankOf(rankedFloorOf(p.requiredRoles)) > rankOf('admin')
  )
    return undefined
  if (READ_KEY_RE.test(p.operationHint)) return undefined
  if (g.kind === 'gql') {
    const sib = GQL_MUTATION_RE.exec(p.operationHint)?.[1]
    if (!sib || p.file !== g.lead.file || sib === g.opId) return undefined
    // A resolver file stem that names its resource couples target AND sibling to it. Only a stem sharing no word with any
    // op in the file (`core.resolver.ts`) relaxes to the single resolver class the file declares.
    const stem = fileStem(g.lead.file),
      on = (op: string): boolean => stem.length >= 3 && op.toLowerCase().includes(stem)
    if (on(g.opId)) return on(sib) ? sib : undefined
    const words = (basename(g.lead.file).split('.')[0] ?? '')
      .toLowerCase()
      .split(
        // @syntactic-regex: Split resolver filename tokens on nonalphanumeric delimiters.
        /[^a-z0-9]+/,
      )
      .filter(w => w.length >= 3)
    const onWord = (op: string): boolean => words.some(w => op.toLowerCase().includes(w))
    return !stemNamesFileOps(model, g.lead.file, onWord) && singleClassFile(model, g.lead.file)
      ? sib
      : undefined
  }
  if (g.kind === 'trpc') {
    const m = TRPC_PROC_RE.exec(canonicalRoleOperationKey(p.operationHint))
    const near = p.file === g.lead.file || sameDirOf(p.file, g.lead.file)
    return m && m[1] === g.router && m[2] !== g.opId && near ? m[2] : undefined
  }
  if (p.file !== g.lead.file && !sameDirOf(p.file, g.lead.file)) return undefined
  const rule = (model.rules ?? []).find(r => r.file === p.file && r.line === p.line)
  return rule && rule.action !== 'read' && rule.enclosingSymbol !== g.lead.enclosingSymbol
    ? rule.enclosingSymbol
    : undefined
}
/** Does any operation extracted from `file` carry a word of the resolver file's stem (`on`)? */
function stemNamesFileOps(model: PremiseModel, file: string, on: (op: string) => boolean): boolean {
  const hints = [
    ...model.rolePremises.filter(p => p.file === file).map(p => p.operationHint),
    ...(model.guardLevelLeads ?? [])
      .filter(l => l.file === file)
      .flatMap(l => [l.enclosingSymbol, l.routeHint ?? '']),
  ]
  // @syntactic-regex: GraphQL operation name after the operation type in a key suffix.
  return hints.some(h => on(/#gql:\w+:([\w$]+)$/.exec(h)?.[1] ?? h))
}
/** One resolver class per file: every weak lead / white-box guard premise in `file` names the same class resource. */
function singleClassFile(model: PremiseModel, file: string): boolean {
  const resources = new Set([
    ...(model.guardLevelLeads ?? []).filter(l => l.file === file).map(l => l.resource),
    ...model.rolePremises
      .filter(p => p.file === file && p.kind === 'whitebox_guard_premise')
      .map(p => p.resource),
  ])
  return resources.size === 1
}

/**
 * Multiplexed resource-group siblings for the mutation `key` (GraphQL resolver, tRPC router, Server Action module). 0-FP:
 * binds ONLY when (a) >= 2 DISTINCT admin-or-higher guarded sibling mutations sit in the same group (or ONE, in an action
 * module whose lone weakly guarded mutation is the target: `loneWeakMutation`); (b) the target does
 * selects a client-chosen entity (`targetInput`, or a route path parameter; structural, never names); (c) the target
 * has no own verified premise (any role, incl. member) and no role / ownership guard tier (only `none` / `authn_only`); and
 * (d) the floor is the LEAST privileged role among the counted siblings. Never on a query / read.
 */
function multiplexedSiblings(model: PremiseModel, key: string): MultiplexedSiblings | undefined {
  if (READ_KEY_RE.test(key) || !model.guardLevelLeads) return undefined
  const gql = GQL_MUTATION_RE.exec(key)?.[1],
    trpc = TRPC_PROC_RE.exec(key),
    action = nextActionId(key)
  const kind: MultiplexKind | undefined = gql
    ? 'gql'
    : trpc
      ? 'trpc'
      : action
        ? 'next-action'
        : undefined
  if (!kind) return undefined
  // The probed operation's own white-box guard / schema annotation (any role, incl. member) always wins (fail-closed).
  if (
    model.rolePremises.some(
      p => p.kind !== 'sibling_handler_premise' && sameOperation(p.operationHint, key),
    )
  )
    return undefined
  const lead = weakLeadFor(model, key, kind, gql ?? trpc?.[2] ?? action!)
  if (!lead || !(lead.targetInput || ROUTE_PARAM_RE.test(lead.routeHint ?? ''))) return undefined
  const opId = gql ?? trpc?.[2] ?? lead.enclosingSymbol
  const g = { kind, lead, opId, ...(trpc ? { router: trpc[1]! } : {}) }
  const byOp = new Map<string, ExtractedRolePremise>()
  for (const p of model.rolePremises) {
    const sib = groupSiblingOpId(model, g, p)
    const prev = sib === undefined ? undefined : byOp.get(sib)
    if (
      sib !== undefined &&
      (!prev || rankOf(rankedFloorOf(p.requiredRoles)) > rankOf(rankedFloorOf(prev.requiredRoles)))
    )
      byOp.set(sib, p)
  }
  const siblings = [...byOp].map(([sib, premise]) => ({ premise, opId: sib }))
  if (
    siblings.length < MULTIPLEXED_GROUP_MIN &&
    !(kind === 'next-action' && siblings.length === 1 && loneWeakMutation(model, lead, siblings))
  )
    return undefined
  const floor = rankRoles(siblings.map(s => rankedFloorOf(s.premise.requiredRoles)!)).at(-1)!
  const stem = fileStem(lead.file)
  const group =
    kind === 'trpc'
      ? g.router!
      : kind === 'gql' && stem.length >= 3 && opId.toLowerCase().includes(stem)
        ? stem
        : lead.resource
  return { kind, lead, opId, group, floor, siblings }
}

/**
 * True when the target lead is the ONLY weaker-than-role, non-read handler in its own and its guarded siblings' files
 * (every other guard-level lead there is a privileged read, and no other handler is a missing-guard lead): one
 * admin-or-higher guarded sibling mutation beside a lone unguarded one then attests the group's policy.
 */
function loneWeakMutation(
  model: PremiseModel,
  lead: GuardLevelLead,
  siblings: readonly { readonly premise: ExtractedRolePremise }[],
): boolean {
  const files = new Set([lead.file, ...siblings.map(s => s.premise.file)])
  const other = (l: { readonly file: string; readonly enclosingSymbol: string }): boolean =>
    files.has(l.file) && l.enclosingSymbol !== lead.enclosingSymbol
  return (
    (model.guardLevelLeads ?? []).every(l => !other(l) || l.sensitivity === 'privileged_read') &&
    !(model.missingGuardLeads ?? []).some(other)
  )
}

/**
 * Kernel `scope: 'target'` white-box guard of a multiplexed sibling group, bound at the probed mutation's own handler
 * (`lead`) and naming the floor role every counted sibling mutation enforces. No positive handler line => fail closed.
 */
function multiplexedTargetGuard(
  g: MultiplexedSiblings,
  key: string,
): AttestedRolePremise | undefined {
  if (!Number.isInteger(g.lead.line) || g.lead.line <= 0) return undefined
  const names = g.siblings.map(s => s.opId).join(', ')
  const label = g.kind === 'gql' ? `resolver ${g.group}` : `${GROUP_NOUN[g.kind]} group ${g.group}`
  return {
    kind: 'whitebox_guard',
    hostVerified: attestHostVerifiedPremise('whitebox_guard'),
    operationKey: key,
    requiredRole: g.floor,
    scope: 'target',
    file: g.lead.file,
    line: g.lead.line,
    symbol: g.opId,
    guardPattern: `${label} sibling mutations (${names}) require ${g.floor}; ${g.opId} omits it`,
  }
}

function multiplexedSiblingPremise(
  model: PremiseModel,
  key: string,
): VerifiedRolePremise | undefined {
  const g = multiplexedSiblings(model, key)
  const kernelPremise = g && multiplexedTargetGuard(g, key)
  if (!g || !kernelPremise) return undefined
  const names = g.siblings.map(s => s.opId)
  return {
    operationKey: key,
    requiredRole: g.floor,
    kind: 'sibling_handler_premise',
    resource: g.group,
    file: g.lead.file,
    line: g.lead.line,
    evidenceSummary:
      `${g.siblings.length} sibling ${GROUP_NOUN[g.kind]}(s) on ${g.group} (${names.join(', ')}) enforce ${g.floor}; ` +
      `${g.opId} enforces no role guard`,
    kernelPremise,
  }
}

/**
 * Concrete REST key bound onto the extracted route table: a non-digit concrete segment (slug / channel) is never folded
 * to `:id` on the wire key, so it binds the unique most specific `:param` template; any exact route always wins.
 */
function routeTableKey(model: PremiseModel, key: string): string {
  const routes = [
    ...model.rolePremises.map(p => p.operationHint),
    ...[
      ...(model.rules ?? []),
      ...(model.guardLevelLeads ?? []),
      ...(model.missingGuardLeads ?? []),
    ].flatMap(r => (r.routeHint ? [r.routeHint] : [])),
  ].map(canonicalRoleOperationKey)
  return slotResolvedRouteKey(key, new Set(routes), r => sameOperation(r, key))
}

function resolvePremise(
  model: PremiseModel,
  operationKey: string,
  withSiblings: boolean,
): VerifiedRolePremise | undefined {
  const key = routeTableKey(model, canonicalRoleOperationKey(operationKey))
  const hits = model.rolePremises.filter(
    p =>
      sameOperation(p.operationHint, key) &&
      (p.kind !== 'sibling_handler_premise' || (withSiblings && attestedSibling(model, p, key))),
  )
  const floors = hits.map(p => floorOf(p.requiredRoles))
  if (floors.length === 0) return withSiblings ? multiplexedSiblingPremise(model, key) : undefined
  const requiredRole = floors.some(r => r === undefined)
    ? undefined
    : leastFloor(floors as string[])
  if (requiredRole === undefined) return undefined
  const p = hits[floors.indexOf(requiredRole)]!
  return {
    operationKey: key,
    requiredRole,
    kind: p.kind,
    resource: p.resource,
    file: p.file,
    line: p.line,
    evidenceSummary: p.evidenceSummary,
  }
}

/**
 * C25: the ONE authoritative, fail-closed lookup of the host-verified role premise guarding `operationKey` (any route
 * shape: REST template, `#gql:` / `#next-action:` suffix, tRPC procedure path), normalized to the canonical
 * `OperationKey` the extractor emits. A sibling-handler premise (an UNGUARDED handler) counts only when attested by a
 * verified sibling guard (`attestedSibling`); a key bound by several premises resolves to the least privileged role any
 * of them requires; no privileged premise => `undefined`. An unpremised weakly guarded GraphQL resolver mutation resolves
 * its resolver / router / action-module sibling group (`multiplexedSiblings`) when the model carries its weak-guard leads.
 */
export function resolveVerifiedRolePremise(
  model: PremiseModel,
  operationKey: string,
): VerifiedRolePremise | undefined {
  return resolvePremise(model, operationKey, true)
}
