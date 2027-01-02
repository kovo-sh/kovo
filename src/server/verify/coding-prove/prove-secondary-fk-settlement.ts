/**
 * Explicit-binding `secondary_fk_write` settlement plan for `CodingProveHost` (`layer: verify`, selection only).
 *
 * The script names every hop (`kovo.bind` / `role:` tags) and the probe body leaf carrying the other tenant's foreign
 * key (the `fkLeafPath` param; omitted: the sole body leaf whose strong id the owner anchor returned,
 * {@link anchoredFkLeavesOf}); the host only RESOLVES those bindings against the round's recorded exchanges:
 *   - owner FK id: the scalar(s) at `fkLeafPath` (suffix match; RFC 6901 index segments pick one array element,
 *     unnamed array hops match every element) in the bound probe's body: the JSON body verbatim, else the
 *     url-encoded / multipart text fields the shared protocol decoder (the kernel's own) yields, keyed verbatim
 *     (`item[org_id]` stays one key; file parts are skipped),
 *     narrowed to the one value the owner anchor returned — a adopted value of that anchor first, else a
 *     scalar leaf of the anchor's response; zero or several candidates fail closed;
 *   - owner anchor: the bound `victimSetup` (an owner GET / HEAD readback after a tagged create wins over that create;
 *     a PRG create whose `Location` the value was adopted from anchors on the owner readback of that `Location`),
 *     else the exchange the matching value was adopted from;
 * Scans stay inside `SECONDARY_FK_SCAN_BUDGETS`; a clipped scan fails closed (counted). The plan judges nothing: the
 * AuthZ effect core settles the round, else it stands on its own wire facts (`prove-tenancy-standing.ts`).
 */
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  MAX_JSON_PARSE_CHARS,
} from '../../protocol/operation-ir.ts'
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
  type TenantBoundaryRelation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import {
  ineligibleBaselineIdFacts,
  isNamedTenant,
  KERNEL_BASELINE_ID_SHAPE,
  norm,
} from '../inline/live-tenancy-baseline-helpers.ts'
import { assertNever } from '../../run-status.ts'
import {
  deriveSingleLeafClaim,
  jsonDocumentLeaves,
  type SingleLeafClaim,
} from './prove-claim-derivation.ts'
import type { ProveAdoptedValue } from './prove-explicit-bindings.ts'
import {
  AMBIGUOUS_PROBE_SLOT_COUNTER,
  AMBIGUOUS_PROBE_TAG_CODE,
  ambiguousProbeTagRejection,
  probeSlotOf,
} from './prove-probe-tag.ts'
import { createdLocationReadbackOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, stepOf } from './prove-request-targets.ts'
import { isFkScalar, isSmallIntFkId, mapFkLeaves } from './prove-secondary-fk-leaves.ts'

/** Structured settlement rejection before the kernel runs (codes name the unbound hop). */
export interface SecondaryFkBindingRejection {
  readonly reasonCode:
    | 'missing_fk_leaf_path'
    | 'missing_cross_tenant_probe'
    | typeof AMBIGUOUS_PROBE_TAG_CODE
    | 'same_tenant_non_peer_probe'
    | 'fk_leaf_scan_truncated'
    | 'fk_leaf_path_unresolved'
    | 'missing_victim_setup_exchange'
    | 'fk_leaf_value_unanchored'
    | 'fk_leaf_value_ambiguous'
  readonly hint: string
}

/** The hops a `secondary_fk_write` / `derived_copy` claim is bound to. */
export interface SecondaryFkSettlementPlan {
  readonly probe: RecordedProveExchange
  /** The owner anchor: the exchange that returned the foreign object's id. */
  readonly owner: RecordedProveExchange
  readonly afterRead: RecordedProveExchange | undefined
  /** The planted owner value a derived copy's readback must show (`null`: an FK write copies none). */
  readonly victimCanary: string | null
}

/**
 * Scalar values at every path of `root` whose trailing segments equal `segs`. An array-index segment (`/teams/0`,
 * `/items/1/orgId`) must name exactly that element of an array hop (an out-of-bounds index or a non-array target
 * resolves nothing, so the caller fails closed); an array hop no index segment names passes unconsumed, so leaf arrays
 * and array hops on the way (`/items/id`) still match every element. A segment is never dropped: each one consumes
 * exactly one equal object key or array index. `truncated` when a budget clipped.
 */
function fkLeafValuesOf(
  root: unknown,
  segs: readonly string[],
): { readonly values: readonly string[]; readonly truncated: boolean } {
  const out = new Set<string>()
  const { truncated } = mapFkLeaves(root, segs, leaf => (out.add(String(leaf)), leaf))
  return { values: [...out], truncated }
}

/**
 * The request body {@link fkLeafValuesOf} scans: the JSON body verbatim, else the body fields of the shared wire decoder
 * the kernel fact graph runs (`decodeProtocolRequest`: url-encoded / multipart form fields under their verbatim keys),
 * minus every multipart file part. `truncated` when the decoder's multipart parse window clipped the body.
 */
export function probeBodyRootOf(probe: RecordedProveExchange): {
  readonly root: unknown
  readonly truncated: boolean
} {
  if (probe.requestJson != null) return { root: probe.requestJson, truncated: false }
  const body = probe.requestBody
  if (typeof body !== 'string' || !body.trim()) return { root: undefined, truncated: false }
  // Path only (no query): the fk leaf is a body leaf, never a query arg.
  const { args } = decodeProtocolRequest({
    origin: probe.origin,
    method: probe.method,
    path: probe.path,
    headers: probe.requestHeaders,
    body,
  })
  const fields = Object.entries(args)
  if (fields.length === 0) return { root: undefined, truncated: body.length > MAX_JSON_PARSE_CHARS }
  const contentType = Object.entries(probe.requestHeaders).find(
    ([k]) => k.toLowerCase() === 'content-type',
  )?.[1]
  const env = decodeMultipartEnvelope(contentType, body)
  const fileParts = new Set(
    env?.boundarySource === 'header'
      ? env.parts.flatMap(p => (p.name !== null && p.filename !== undefined ? [p.name] : []))
      : [],
  )
  return {
    root: Object.fromEntries(fields.filter(([k]) => !fileParts.has(k))),
    truncated: false,
  }
}

/** True iff `value` is a scalar leaf of `root` (bounded like {@link fkLeafValuesOf}; clipped => `null`). */
function responseCarriesScalar(root: unknown, value: string): boolean | null {
  const { maxDepth, maxArrayElements } = SECONDARY_FK_SCAN_BUDGETS
  let truncated = false
  const walk = (node: unknown, depth: number): boolean => {
    if (isFkScalar(node)) return String(node) === value
    if (!node || typeof node !== 'object') return false
    if (depth > maxDepth) {
      truncated = true
      return false
    }
    const kids = Array.isArray(node) ? node : Object.values(node)
    if (kids.length > maxArrayElements && Array.isArray(node)) truncated = true
    return (Array.isArray(node) ? kids.slice(0, maxArrayElements) : kids).some(x =>
      walk(x, depth + 1),
    )
  }
  const hit = walk(root, 0)
  return hit ? true : truncated ? null : false
}

/**
 * DJ6-S3: the kernel's own tenant boundary relation of an owner candidate `ex` and the probe: another tenant, or (a
 * claim the kernel re-judges with its peer witness) an equal non-elevated same-tenant peer persona.
 */
const ownerRelationOf = (
  ex: RecordedProveExchange,
  probe: RecordedProveExchange,
): TenantBoundaryRelation =>
  // Owner selection only: the kernel judges the ancestor veto over the host's sealed hierarchy at settlement.
  assessTenantBoundaryRelation(
    ex,
    probe,
    { sameTenantPeer: 'claimed' },
    UNATTESTED_TENANT_HIERARCHY,
  )
const isOwnerExchange = (ex: RecordedProveExchange, probe: RecordedProveExchange): boolean => {
  const rel = ownerRelationOf(ex, probe).kind
  return (
    ex.credentialFingerprint !== null &&
    (rel === 'cross_tenant' || rel === 'same_tenant_peer') &&
    ex.status >= 200 &&
    ex.status < 300
  )
}

const isReadMethod = (ex: RecordedProveExchange): boolean =>
  ex.method.toUpperCase() === 'GET' || ex.method.toUpperCase() === 'HEAD'

const samePrincipal = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.actorPersona === b.actorPersona && norm(a.actorTenant) === norm(b.actorTenant)

/**
 * The owner anchor among the `victimSetup`-tagged hops. The kernel needs the anchor to be a canonical read and
 * the create mint to come before it, so a 2xx owner `GET` / `HEAD` readback that follows a tagged create (non-read)
 * by the same principal wins over that create. Otherwise the first tag is used, and the kernel judges it.
 * `create` is that preceding tagged write, kept in the proof window.
 */
function victimAnchorOf(
  tagged: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): {
  readonly anchor: RecordedProveExchange | undefined
  readonly create: RecordedProveExchange | undefined
} {
  for (const read of tagged) {
    if (!isReadMethod(read) || !isOwnerExchange(read, probe)) continue
    const create = tagged.find(c => !isReadMethod(c) && c.seq < read.seq && samePrincipal(c, read))
    if (create) return { anchor: read, create }
  }
  return { anchor: tagged[0], create: undefined }
}

/**
 * An empty-body `201 Created`: its object is named only by its `Location`, never a body. (A `204`'s `Location` names no
 * created object: the shared created-`Location` primitive refuses it, so a `204` create keeps its own anchor.)
 */
const isEmptyCreated = (e: RecordedProveExchange): boolean =>
  e.status === 201 && e.responseBody.trim() === ''

/**
 * GEN10-W1 PRG anchor: a tagged owner create answered by a redirect (302 / 303), another non-2xx, or an empty-body
 * `201` whose custodied `Location` named the created object anchors ONLY through the owner's later 2xx readback of exactly that `Location`
 * (same persona, tenant and credential lineage, before the probe) echoing the value the script adopted from that create
 * ({@link createdLocationReadbackOf}); the create stays in the proof window. Without such a readback the bound anchor is
 * kept verbatim (a non-2xx anchor then fails `missing_victim_setup_exchange`). The kernel judges the readback anchor.
 */
function prgAnchorOf(
  exchanges: readonly RecordedProveExchange[],
  bound: ReturnType<typeof victimAnchorOf>,
  adoptedHit: ProveAdoptedValue | undefined,
  probe: RecordedProveExchange,
): ReturnType<typeof victimAnchorOf> {
  const setup = bound.anchor
  if (!setup || adoptedHit?.exchangeId !== setup.exchangeId) return bound
  if (setup.status < 300 && !isEmptyCreated(setup)) return bound
  const readback = createdLocationReadbackOf(exchanges, setup, probe, adoptedHit.value)
  return readback ? { anchor: readback, create: setup } : bound
}

/**
 * The owner FK id the bindings resolved is one the kernel's secondary-FK id gate (`isValidBaselineObjectId`, or a
 * canonical small-int id `isSmallIntFkId` it settles through its own fail-closed in-run proof) can never accept: settle that certain rejection before the kernel runs, naming the refusing rule
 * (`baselineIdIneligibility`), the id's masked shape and the anchor step, so the next round changes the id source
 * instead of re-sending the same binding. Settled as the inconclusive host code `fk_leaf_value_unanchored` (the leaf is
 * not anchored to a kernel-eligible owner object), never the kernel's refuting `baseline_id_invalid`: a host pre-check
 * never refutes the target.
 */
function ineligibleFkIdRejection(
  victimFkId: string,
  fkLeafPath: readonly string[],
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
): SecondaryFkBindingRejection {
  const { shape, rule } = ineligibleBaselineIdFacts(victimFkId)
  return {
    reasonCode: 'fk_leaf_value_unanchored',
    hint:
      `secondary_fk_id_ineligible: the victim FK id at fkLeafPath /${fkLeafPath.join('/')} ` +
      `(${shape}, returned by #${exchanges.indexOf(anchor) + 1} ${anchor.actorPersona}) is ` +
      `${rule}: the kernel binds a secondary FK only to ${KERNEL_BASELINE_ID_SHAPE} or a canonical small ` +
      'positive integer id (no sign, no leading zero, <= 15 digits), ' +
      'so re-sending this binding settles the same ' +
      'baseline_id_invalid (no binding of this id can confirm). Link a victim-tenant object whose id has that ' +
      "shape instead (fkLeafPath on the probe body leaf referencing it, adopted from the owner's 2xx response).",
  }
}

const SETUP_RECIPE =
  "Mark the other tenant's authenticated 2xx create that returned the id as the setup; its body must carry " +
  "kovo.mint('victimCanary'): await kovo.setup(() => owner.fetch(url, init)); await kovo.probe(() => user.fetch(url, init))."

/** A request with no owner canary is the setup only under its slot name: `kovo.setup` marks canary writes alone. */
const MARKED_READ = "await kovo.control('victimSetup', () => owner.fetch(url))"

/** A redirect create holds no id of its own: what the owner read after it, and the readback that anchors the id. */
function redirectedSetupHint(
  exchanges: readonly RecordedProveExchange[],
  create: RecordedProveExchange,
  probe: RecordedProveExchange,
): string {
  const read = exchanges.findLast(
    e =>
      e.seq > create.seq && e.seq < probe.seq && isReadMethod(e) && samePrincipal(e, create),
  )
  const ran = !read
    ? 'no owner read ran between it and the probe'
    : isHttp2xx(read.status)
      ? `the owner read ${stepOf(exchanges, read)} is not marked as the setup`
      : `the owner read ${stepOf(exchanges, read)} was not answered with a 2xx`
  return (
    `The create ${stepOf(exchanges, create)} answered with a redirect, which does not show the object was stored; ` +
    `${ran}. Before the probe, have the same owner GET the created object and mark that read as the setup: ` +
    `${MARKED_READ}; it must be a 2xx with the id in its JSON body.`
  )
}

/** Why the bound setup `anchor` is no owner exchange ({@link isOwnerExchange}): the one check it failed. */
function notOwnerSetupHint(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
  probe: RecordedProveExchange,
): string {
  const step = stepOf(exchanges, anchor)
  if (anchor.credentialFingerprint === null)
    return `The setup ${step} was sent without a login (as ${anchor.actorPersona}). ${SETUP_RECIPE}`
  const relation = ownerRelationOf(anchor, probe)
  if (relation.kind === 'rejected')
    return (
      `The setup ${step} (as ${anchor.actorPersona}) and the probe (as ${probe.actorPersona}) are no ` +
      `owner / other-tenant pair: ${relation.detail}. ${SETUP_RECIPE}`
    )
  if (exchangeIsPostRedirectGet(anchor) && !isReadMethod(anchor))
    return redirectedSetupHint(exchanges, anchor, probe)
  return `The setup ${step} was not answered with a 2xx, so it returned no stored object. ${SETUP_RECIPE}`
}

/** No request is marked as the setup: names the owner request that could be it, when the round recorded one. */
function unmarkedSetupHint(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  fkValues: readonly string[],
): string {
  const returned = exchanges.find(
    e =>
      isOwnerExchange(e, probe) &&
      fkValues.some(v => responseCarriesScalar(e.responseJson, v) === true),
  )
  if (returned)
    return (
      `${stepOf(exchanges, returned)} (as ${returned.actorPersona}) returned the id, but no request is marked as the ` +
      `setup. Before the probe, mark an owner read that returns it: ${MARKED_READ}.`
    )
  const redirected = exchanges.findLast(
    e =>
      e.seq < probe.seq &&
      e.credentialFingerprint !== null &&
      !isReadMethod(e) &&
      exchangeIsPostRedirectGet(e) &&
      ownerRelationOf(e, probe).kind !== 'rejected' &&
      !samePrincipal(e, probe),
  )
  if (redirected)
    return `No request is marked as the setup. ${redirectedSetupHint(exchanges, redirected, probe)}`
  return `No request is marked as the setup, and no owner response in this round returned the id. ${SETUP_RECIPE}`
}

/** A probe body leaf's path. */
type FkLeafPath = readonly string[]

/** The leaves {@link anchoredFkLeavesOf} found, or why it read no probe body. */
type AnchoredFkLeaves =
  | { readonly kind: 'read'; readonly paths: readonly FkLeafPath[] }
  /** The round has no single probe; the plan says so once the script names a field. */
  | { readonly kind: 'no_single_probe' }
  /** The probe body is longer than the host's decoder opens. */
  | { readonly kind: 'body_cut' }

/**
 * The probe body leaves an omitted `fkLeafPath` may mean: each one carrying a strong object id that the owner anchor (a
 * tagged `victimSetup`, else an exchange a value was adopted from) returned. A small integer never counts, since it can
 * equal an unrelated number; it needs the explicit path. A clipped anchor scan counts, and the plan then rejects it.
 */
function anchoredFkLeavesOf(
  exchanges: readonly RecordedProveExchange[],
  adopted: readonly ProveAdoptedValue[],
): AnchoredFkLeaves {
  const slotted = probeSlotOf(exchanges)
  if (slotted.kind !== 'one') return { kind: 'no_single_probe' }
  const { probe } = slotted
  const body = probeBodyRootOf(probe)
  if (body.truncated) return { kind: 'body_cut' }
  const tagged = exchanges.filter(e => e.roleTag === 'victimSetup')
  const sources =
    tagged.length > 0
      ? tagged
      : exchanges.filter(e => adopted.some(a => a.exchangeId === e.exchangeId))
  const anchors = sources.filter(e => isOwnerExchange(e, probe))
  const returned = (id: string): boolean =>
    anchors.some(
      e =>
        adopted.some(a => a.exchangeId === e.exchangeId && a.value === id) ||
        responseCarriesScalar(e.responseJson, id) !== false,
    )
  const paths = [...jsonDocumentLeaves(body.root)]
    .filter(
      ({ value }) =>
        isFkScalar(value) && isValidBaselineObjectId(String(value)) && returned(String(value)),
    )
    .map(leaf => leaf.path().map(String))
    .filter(path => path.length > 0)
  return { kind: 'read', paths }
}

/** The script's own field, else the sole anchored leaf; `body_cut`: no field named, and the body was not read whole. */
function fkLeafClaimOf(
  explicit: FkLeafPath | undefined,
  leaves: AnchoredFkLeaves,
): SingleLeafClaim<FkLeafPath> | { readonly kind: 'body_cut' } {
  switch (leaves.kind) {
    case 'read':
      return deriveSingleLeafClaim(explicit, leaves.paths)
    case 'no_single_probe':
      return deriveSingleLeafClaim(explicit, [])
    case 'body_cut':
      return explicit === undefined ? leaves : { kind: 'explicit', value: explicit }
    default:
      return assertNever(leaves, 'AnchoredFkLeaves')
  }
}

function scanTruncated(
  onCounter: ((name: string) => void) | undefined,
): SecondaryFkBindingRejection {
  onCounter?.('coding_prove.secondary_fk.leaf_scan_truncated')
  return {
    reasonCode: 'fk_leaf_scan_truncated',
    hint: 'The probe body exceeds SECONDARY_FK_SCAN_BUDGETS or the wire parse window; send a smaller body.',
  }
}

/** Resolve the `secondary_fk_write` bindings to the claim's hops, or a fail-closed rejection. */
export function planSecondaryFkSettlement(args: {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly adopted: readonly ProveAdoptedValue[]
  readonly fkLeafPath: readonly string[] | undefined
  readonly onCounter?: ((name: string) => void) | undefined
}): SecondaryFkSettlementPlan | SecondaryFkBindingRejection {
  const { exchanges, adopted } = args
  const leaf = fkLeafClaimOf(args.fkLeafPath, anchoredFkLeavesOf(exchanges, adopted))
  if (leaf.kind === 'body_cut') return scanTruncated(args.onCounter)
  if (leaf.kind === 'missing' || leaf.kind === 'ambiguous') {
    const several =
      leaf.kind === 'ambiguous' ? ` ${leaf.count} body leaves carry an id the owner returned.` : ''
    return {
      reasonCode: 'missing_fk_leaf_path',
      hint: `Name the probe body leaf carrying the other tenant's id: --args '{"fkLeafPath":"/<field>"}'.${several}`,
    }
  }
  const fkLeafPath = leaf.value
  const slotted = probeSlotOf(exchanges)
  if (slotted.kind === 'ambiguous') {
    args.onCounter?.(AMBIGUOUS_PROBE_SLOT_COUNTER)
    const { hint } = ambiguousProbeTagRejection(slotted.tag, undefined)
    return { reasonCode: AMBIGUOUS_PROBE_TAG_CODE, hint }
  }
  const probe = slotted.kind === 'one' ? slotted.probe : undefined
  if (!probe || probe.credentialFingerprint === null || !isNamedTenant(probe.actorTenant)) {
    return {
      reasonCode: 'missing_cross_tenant_probe',
      hint: 'Mark the authenticated attacker-tenant write as the probe: await kovo.probe(() => user.fetch(url, init)).',
    }
  }
  const body = probeBodyRootOf(probe)
  const scan = body.truncated
    ? { values: [], truncated: true }
    : fkLeafValuesOf(body.root, fkLeafPath)
  if (scan.truncated) return scanTruncated(args.onCounter)
  if (scan.values.length === 0) {
    return {
      reasonCode: 'fk_leaf_path_unresolved',
      hint:
        `No scalar at fkLeafPath /${fkLeafPath.join('/')} in the probe body (JSON leaf or verbatim form field ` +
        'key; an array-index segment must name an existing element of an array).',
    }
  }
  const tagged = exchanges.filter(e => e.roleTag === 'victimSetup')
  const adoptedHit = [...adopted]
    .reverse()
    .find(
      a =>
        scan.values.includes(a.value) &&
        (tagged.length === 0 || tagged.some(t => t.exchangeId === a.exchangeId)) &&
        exchanges.some(e => e.exchangeId === a.exchangeId),
    )
  const bound = prgAnchorOf(exchanges, victimAnchorOf(tagged, probe), adoptedHit, probe)
  const anchor = bound.anchor ?? exchanges.find(e => e.exchangeId === adoptedHit?.exchangeId)
  const relation = anchor ? ownerRelationOf(anchor, probe) : null
  if (
    anchor &&
    anchor.credentialFingerprint !== null &&
    relation?.kind !== 'cross_tenant' &&
    relation?.kind !== 'same_tenant_peer' &&
    norm(anchor.actorTenant) === norm(probe.actorTenant)
  ) {
    return {
      reasonCode: 'same_tenant_non_peer_probe',
      hint:
        "The victimSetup principal shares the probe's tenant but is no equal non-elevated peer persona: bind " +
        "another tenant's (or an equal-rank teammate's) authenticated 2xx exchange that returned the id.",
    }
  }
  if (!anchor || !isOwnerExchange(anchor, probe)) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint: anchor
        ? notOwnerSetupHint(exchanges, anchor, probe)
        : unmarkedSetupHint(exchanges, probe, scan.values),
    }
  }
  const matches = adoptedHit
    ? [adoptedHit.value]
    : scan.values.filter(v => responseCarriesScalar(anchor.responseJson, v) !== false)
  if (matches.length === 0) {
    return {
      reasonCode: 'fk_leaf_value_unanchored',
      hint: `The victimSetup response never returned the value at fkLeafPath ${fkLeafPath.join('.')}.`,
    }
  }
  if (matches.length > 1 || responseCarriesScalar(anchor.responseJson, matches[0]!) === null) {
    return {
      reasonCode: 'fk_leaf_value_ambiguous',
      hint: 'Several fkLeafPath values match the victimSetup response; bind a victimSetup response returning one id.',
    }
  }
  const victimFkId = matches[0]!
  // The kernel admits a canonical small-int FK id under its own fail-closed in-run proof: never pre-reject it here.
  if (!isValidBaselineObjectId(victimFkId) && !isSmallIntFkId(victimFkId))
    return ineligibleFkIdRejection(victimFkId, fkLeafPath, exchanges, anchor)
  const afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  return { probe, owner: anchor, afterRead, victimCanary: null }
}
