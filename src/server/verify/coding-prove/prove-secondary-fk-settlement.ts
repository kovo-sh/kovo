/**
 * Explicit-binding `secondary_fk_write` settlement input for `CodingProveHost` (`layer: verify`, selection only).
 *
 * The script names every hop (`kovo.bind` / `role:` tags) and the probe body leaf carrying the other tenant's foreign
 * key (the `fkLeafPath` param); the host only RESOLVES those bindings against the round's recorded exchanges:
 *   - owner FK id: the scalar(s) at `fkLeafPath` (suffix match; RFC 6901 index segments pick one array element,
 *     unnamed array hops match every element) in the bound probe's body: the JSON body verbatim, else the
 *     url-encoded / multipart text fields the shared protocol decoder (the kernel's own) yields, keyed verbatim
 *     (`item[org_id]` stays one key; file parts are skipped),
 *     narrowed to the one value the owner anchor returned — a adopted value of that anchor first, else a
 *     scalar leaf of the anchor's response; zero or several candidates fail closed;
 *   - owner anchor: the bound `victimSetup` (an owner GET / HEAD readback after a tagged create wins over that create;
 *     a PRG create whose `Location` the value was adopted from anchors on the owner readback of that `Location`),
 *     else the exchange the matching value was adopted from;
 *   - `beforeRead`: a 2xx owner-tenant GET / HEAD readback wins over a prober denial-leg read sharing the tag;
 *   - `secondaryFkField`: `fkLeafPath` joined with `.` verbatim (never a host name canonicalization).
 * Scans stay inside `SECONDARY_FK_SCAN_BUDGETS`; a clipped scan fails closed (counted). The untouched kernel judges
 * tenancy, anchors, baselines, readbacks and ordering.
 */
import type { HostCanaryMintRecord, TenancyCanaryInput } from '../../kernel/index.ts'
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  MAX_JSON_PARSE_CHARS,
} from '../../protocol/operation-ir.ts'
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
  boundarySideOf,
  onOwnerSide,
  type TenantBoundaryRelation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import {
  ineligibleBaselineIdFacts,
  isNamedTenant,
  KERNEL_BASELINE_ID_SHAPE,
  norm,
} from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveAdoptedValue } from './prove-explicit-bindings.ts'
import { toTenancyExchange as tenancyViewOf } from './prove-exchange-views.ts'
import {
  AMBIGUOUS_PROBE_SLOT_COUNTER,
  AMBIGUOUS_PROBE_TAG_CODE,
  ambiguousProbeTagRejection,
  probeSlotOf,
} from './prove-probe-tag.ts'
import type { RoundCredentialCustody } from './prove-round-credential-custody.ts'
import { createdLocationReadbackOf } from './prove-redirect-create.ts'
import { originQuiesceInputOf, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  isFkScalar,
  isSmallIntFkId,
  mapFkLeaves,
  smallIntFkControlPremiseOf,
  type SmallIntFkControlPremise,
} from './prove-secondary-fk-int-control.ts'
import {
  isOwnFkWitnessArm,
  ownFkControlPremiseOf,
  ownFkWitnessOf,
  type OwnFkControlPremise,
} from './prove-secondary-fk-own-control.ts'
import { bindMutationCanary } from './support/owner-canary-binding.ts'
import { hostMintLedgerOf, type ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'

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

export interface SecondaryFkSettlementPlan {
  readonly probe: RecordedProveExchange
  readonly fkControl: SmallIntFkControlPremise
  /** pmr-ffcab819c9df: the `own_fk_differential` attach witness premise the host brokers after `afterRead`. */
  readonly ownFkControl: OwnFkControlPremise
  /** The proof window the kernel judges (owner anchor, bound baselines / readbacks, probe): its origin must be quiesced. */
  readonly window: readonly RecordedProveExchange[]
  /**
   * Built AFTER the host anon control ran, so the transcript and anon arms include it. The run-wide
   * `priorRunGrants` and the window's origin quiescence are required arguments so neither the kernel's sibling-grant
   * veto nor its quiesce-proof gate can ever be silently dropped.
   */
  readonly kernelInput: (
    priorRunGrants: TenancyCanaryInput['priorRunGrants'],
    quiesce: ProveQuiesceWindow,
  ) => TenancyCanaryInput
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
 * The probe body {@link fkLeafValuesOf} scans: the JSON body verbatim, else the body fields of the shared wire decoder
 * the kernel fact graph runs (`decodeProtocolRequest`: url-encoded / multipart form fields under their verbatim keys),
 * minus every multipart file part. `truncated` when the decoder's multipart parse window clipped the body.
 */
function probeBodyRootOf(probe: RecordedProveExchange): {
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
 * The `beforeRead` slot: a 2xx owner-tenant `GET` / `HEAD` readback (the read the kernel's before-readback gate
 * admits) wins over a prober denial-leg read sharing the tag. When only a prober denial leg carries the tag, the
 * owner anchor persona's own recorded 2xx read of that same request line (origin, method, path and query) sent
 * before the probe binds instead: the served half of the kernel's denied / served exact read pair, a host-recorded
 * principal_b read (never synthesized). Otherwise the first tag is used, and the kernel judges it.
 */
function beforeReadOf(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
  probe: RecordedProveExchange,
): RecordedProveExchange | undefined {
  const tagged = exchanges.filter(e => e.roleTag === 'beforeRead')
  // DJ6-S3: the owner side of the kernel's boundary relation (tenant-wide cross-tenant, the owner persona for a peer).
  const rel = ownerRelationOf(anchor, probe)
  const victimRead = (e: RecordedProveExchange): boolean =>
    isReadMethod(e) &&
    e.credentialFingerprint !== null &&
    e.status >= 200 &&
    e.status < 300 &&
    rel.kind !== 'rejected' &&
    onOwnerSide(rel, boundarySideOf(rel, e))
  const servedTwin = exchanges.find(
    e =>
      e.exchangeId !== anchor.exchangeId &&
      e.seq < probe.seq &&
      victimRead(e) &&
      e.actorPersona === anchor.actorPersona &&
      tagged.some(
        t => t.origin === e.origin && t.method === e.method && t.pathAndQuery === e.pathAndQuery,
      ),
  )
  return tagged.find(victimRead) ?? servedTwin ?? tagged[0]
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

/** Resolve the explicit `secondary_fk_write` bindings into the kernel input, or a fail-closed rejection. */
export function planSecondaryFkSettlement(args: {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly canaries: readonly ProveCanaryMint[]
  readonly adopted: readonly ProveAdoptedValue[]
  readonly fkLeafPath: readonly string[] | undefined
  readonly onCounter?: ((name: string) => void) | undefined
  /** EP-PROBE-ISO P0-2: each hop's host-attested credential custody (its run fact's; `roundHopCredentialCustody`). */
  readonly credentialCustodyOf: (ex: RecordedProveExchange) => RoundCredentialCustody
}): SecondaryFkSettlementPlan | SecondaryFkBindingRejection {
  const { exchanges, canaries, adopted, fkLeafPath } = args
  const toTenancyExchange = (ex: RecordedProveExchange) =>
    tenancyViewOf(ex, args.credentialCustodyOf(ex))
  if (!fkLeafPath) {
    return {
      reasonCode: 'missing_fk_leaf_path',
      hint: `Name the probe body leaf carrying the other tenant's id: --args '{"fkLeafPath":"/<field>"}'.`,
    }
  }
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
      hint: 'Mark the authenticated attacker-tenant write as the probe: await kovo.prove({ probe: () => user.fetch(url, init) }).',
    }
  }
  const body = probeBodyRootOf(probe)
  const scan = body.truncated
    ? { values: [], truncated: true }
    : fkLeafValuesOf(body.root, fkLeafPath)
  if (scan.truncated) {
    args.onCounter?.('coding_prove.secondary_fk.leaf_scan_truncated')
    return {
      reasonCode: 'fk_leaf_scan_truncated',
      hint: 'The probe body exceeds SECONDARY_FK_SCAN_BUDGETS or the wire parse window; send a smaller body.',
    }
  }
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
      hint:
        "Mark the other tenant's authenticated 2xx create that returned the id as the setup; its body must carry " +
        "kovo.mint('victimCanary'): await kovo.prove({ setup: created, probe: () => user.fetch(url, init) }).",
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
  const mutationMint = bindMutationCanary(canaries, probe, {
    kind: 'owner_exchange',
    exchange: anchor,
  })
  const ownerMint: HostCanaryMintRecord = {
    canary: victimFkId,
    ownerPersona: anchor.actorPersona,
    ownerTenant: anchor.actorTenant!,
    purpose: 'victim_baseline_id',
    mintedInExchangeId: anchor.exchangeId,
    mintedSeq: anchor.seq,
  }
  const slot = (tag: string) => exchanges.find(e => e.roleTag === tag)
  const [attackerBaseline, afterRead] = [slot('attackerBaseline'), slot('afterRead')]
  const beforeRead = beforeReadOf(exchanges, anchor, probe)
  const window = [bound.create, anchor, attackerBaseline, beforeRead, probe, afterRead]
  const ownFkControl = ownFkControlPremiseOf({
    probe,
    anchor,
    attackerBaseline,
    afterRead,
    victimFkId,
    fkLeafPath,
    mutation: mutationMint,
  })
  const kernelInput = (
    priorRunGrants: TenancyCanaryInput['priorRunGrants'],
    quiesce: ProveQuiesceWindow,
  ): TenancyCanaryInput => {
    // The witness arms ride their typed slot only (never the proof transcript): read after the host sent them.
    const witness = ownFkWitnessOf(ownFkControl, exchanges, canaries, toTenancyExchange)
    const proof = exchanges.filter(e => !isOwnFkWitnessArm(e))
    return {
      mode: 'secondary_fk_write',
      victimCanary: victimFkId,
      ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
      secondaryFkField: fkLeafPath.join('.'),
      hostMintLedger: [...hostMintLedgerOf(canaries, null), ownerMint],
      victimSetupExchange: toTenancyExchange(anchor),
      ...(attackerBaseline
        ? { attackerBaselineExchange: toTenancyExchange(attackerBaseline) }
        : {}),
      ...(beforeRead ? { beforeReadExchange: toTenancyExchange(beforeRead) } : {}),
      probeExchange: toTenancyExchange(probe),
      ...(afterRead ? { afterReadExchange: toTenancyExchange(afterRead) } : {}),
      ...(witness ? { secondaryFkAttachWitness: witness } : {}),
      controlExchanges: proof.filter(e => e.roleTag === 'control').map(toTenancyExchange),
      anonExchanges: proof.filter(e => e.actorPersona === 'anonymous').map(toTenancyExchange),
      transcript: proof.map(toTenancyExchange),
      priorRunGrants,
      ...originQuiesceInputOf(quiesce),
      // DJ6-S3: an equal-rank same-tenant owner is a peer claim the kernel settles owner-side only.
      ...(relation?.kind === 'same_tenant_peer' ? { peerIsolation: true } : {}),
    }
  }
  return {
    probe,
    fkControl: smallIntFkControlPremiseOf(victimFkId, fkLeafPath),
    ownFkControl,
    window: window.filter((e): e is RecordedProveExchange => e !== undefined),
    kernelInput,
  }
}
