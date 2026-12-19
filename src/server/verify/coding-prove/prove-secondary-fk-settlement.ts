/**
 * Explicit-binding `secondary_fk_write` settlement input for `CodingProveHost` (`layer: verify`, selection only).
 *
 * The script names every hop (`kovo.bind` / `role:` tags) and the probe body leaf carrying the other tenant's foreign
 * key (`kovo.bind({ fkLeafPath })`); the host only RESOLVES those bindings against the round's recorded exchanges:
 *   - victim FK id: the scalar(s) at `fkLeafPath` (suffix match; RFC 6901 index segments pick one array element,
 *     unnamed array hops match every element) in the bound probe's body: the JSON body verbatim, else the
 *     url-encoded / multipart text fields the shared protocol decoder (the kernel's own) yields, keyed verbatim
 *     (`item[org_id]` stays one key; file parts are skipped),
 *     narrowed to the one value the victim anchor returned — a adopted value of that anchor first, else a
 *     scalar leaf of the anchor's response; zero or several candidates fail closed;
 *   - victim anchor: the bound `victimSetup` (an owner GET / HEAD readback after a tagged create wins over that create;
 *     a PRG create whose `Location` the value was adopted from anchors on the owner readback of that `Location`),
 *     else the exchange the matching value was adopted from;
 *   - `beforeRead`: a 2xx victim-tenant GET / HEAD readback wins over a prober denial-leg read sharing the tag;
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
import { isSmallIntKey as isSmallIntFkId } from '../../kernel/support/object-binding-scope.ts'
import {
  ineligibleBaselineIdFacts,
  isNamedTenant,
  KERNEL_BASELINE_ID_SHAPE,
  norm,
} from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveAdoptedValue } from './prove-explicit-bindings.ts'
import { toTenancyExchange as tenancyViewOf } from './prove-exchange-views.ts'
import type { RoundCredentialCustody } from './prove-round-credential-custody.ts'
import { createdLocationReadbackOf } from './prove-redirect-create.ts'
import { originQuiesceInputOf, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  bindMutationCanary,
  hostMintLedgerOf,
  type ProveCanaryMint,
} from './prove-tenant-choreography.ts'

/** Structured settlement rejection before the kernel runs (codes name the unbound hop). */
export interface SecondaryFkBindingRejection {
  readonly reasonCode:
    | 'missing_fk_leaf_path'
    | 'missing_cross_tenant_probe'
    | 'fk_leaf_scan_truncated'
    | 'fk_leaf_path_unresolved'
    | 'missing_victim_setup_exchange'
    | 'fk_leaf_value_unanchored'
    | 'fk_leaf_value_ambiguous'
  readonly hint: string
}

/**
 * The premise of the host-brokered unissued-id control (`prove-secondary-fk-int-control.ts`): a canonical small-int
 * victim FK id the kernel admits only beside a refused same-op control carrying another, never-served small int.
 */
export type SmallIntFkControlPremise =
  | {
      readonly kind: 'small_int'
      readonly victimFkId: string
      readonly fkLeafPath: readonly string[]
    }
  | { readonly kind: 'none' }

export interface SecondaryFkSettlementPlan {
  readonly probe: RecordedProveExchange
  readonly fkControl: SmallIntFkControlPremise
  /** The proof window the kernel judges (victim anchor, bound baselines / readbacks, probe): its origin must be quiesced. */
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

const isScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))

/** RFC 6901 array-index token (`0` or a non-zero-led decimal); `01`, `-1`, `1.5` never index an array. */
const isArrayIndexToken = (seg: string): boolean => /^(?:0|[1-9][0-9]*)$/.test(seg)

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
 * `root` rebuilt with every scalar at an `fkLeafPath` match ({@link fkLeafValuesOf} semantics) replaced by `fn(leaf)`;
 * every other node is kept verbatim. `truncated` when a budget clipped (the caller fails closed).
 */
export function mapFkLeaves(
  root: unknown,
  segs: readonly string[],
  fn: (leaf: string | number) => unknown,
): { readonly root: unknown; readonly truncated: boolean } {
  const { maxDepth, maxArrayElements } = SECONDARY_FK_SCAN_BUDGETS
  let truncated = false
  // States: how many leading `segs` the path so far ends with (0 keeps a match free to start deeper).
  const step = (states: ReadonlySet<number>, next: (i: number) => number | null): Set<number> => {
    const after = new Set<number>([0])
    for (const i of states) {
      const n = next(i)
      if (n !== null) after.add(n)
    }
    return after
  }
  const walk = (node: unknown, states: ReadonlySet<number>, depth: number): unknown => {
    if (isScalar(node)) return states.has(segs.length) ? fn(node) : node
    if (!node || typeof node !== 'object') return node
    if (depth > maxDepth) {
      truncated = true
      return node
    }
    if (Array.isArray(node)) {
      if (node.length > maxArrayElements) truncated = true
      return node.map((x, idx) => {
        if (idx >= maxArrayElements) return x
        const viaIndex = (i: number): number | null => {
          const seg = segs[i]
          if (seg === undefined || !isArrayIndexToken(seg)) return i
          return seg === String(idx) ? i + 1 : null
        }
        return walk(x, step(states, viaIndex), depth + 1)
      })
    }
    return Object.fromEntries(
      Object.entries(node).map(([k, v]) => [
        k,
        walk(
          v,
          step(states, i => (segs[i] === k ? i + 1 : null)),
          depth + 1,
        ),
      ]),
    )
  }
  return { root: walk(root, new Set([0]), 0), truncated }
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
    if (isScalar(node)) return String(node) === value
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

const isOwnerExchange = (ex: RecordedProveExchange, attackerTenant: string): boolean =>
  ex.credentialFingerprint !== null &&
  isNamedTenant(ex.actorTenant) &&
  norm(ex.actorTenant) !== attackerTenant &&
  ex.status >= 200 &&
  ex.status < 300

const isReadMethod = (ex: RecordedProveExchange): boolean =>
  ex.method.toUpperCase() === 'GET' || ex.method.toUpperCase() === 'HEAD'

const samePrincipal = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.actorPersona === b.actorPersona && norm(a.actorTenant) === norm(b.actorTenant)

/**
 * The victim anchor among the `victimSetup`-tagged hops. The kernel needs the anchor to be a canonical read and
 * the create mint to come before it, so a 2xx owner `GET` / `HEAD` readback that follows a tagged create (non-read)
 * by the same principal wins over that create. Otherwise the first tag is used, and the kernel judges it.
 * `create` is that preceding tagged write, kept in the proof window.
 */
function victimAnchorOf(
  tagged: readonly RecordedProveExchange[],
  attackerTenant: string,
): {
  readonly anchor: RecordedProveExchange | undefined
  readonly create: RecordedProveExchange | undefined
} {
  for (const read of tagged) {
    if (!isReadMethod(read) || !isOwnerExchange(read, attackerTenant)) continue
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
 * The `beforeRead` slot: a 2xx victim-tenant `GET` / `HEAD` readback (the read the kernel's before-readback gate
 * admits) wins over a prober denial-leg read sharing the tag. When only a prober denial leg carries the tag, the
 * victim anchor persona's own recorded 2xx read of that same request line (origin, method, path and query) sent
 * before the probe binds instead: the served half of the kernel's denied / served exact read pair, a host-recorded
 * principal_b read (never synthesized). Otherwise the first tag is used, and the kernel judges it.
 */
function beforeReadOf(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
  probe: RecordedProveExchange,
): RecordedProveExchange | undefined {
  const tagged = exchanges.filter(e => e.roleTag === 'beforeRead')
  const victimRead = (e: RecordedProveExchange): boolean =>
    isReadMethod(e) &&
    e.credentialFingerprint !== null &&
    e.status >= 200 &&
    e.status < 300 &&
    isNamedTenant(e.actorTenant) &&
    norm(e.actorTenant) === norm(anchor.actorTenant)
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
 * The victim FK id the bindings resolved is one the kernel's secondary-FK id gate (`isValidBaselineObjectId`, or a
 * canonical small-int id `isSmallIntFkId` it settles through its own fail-closed in-run proof) can never accept: settle that certain rejection before the kernel runs, naming the refusing rule
 * (`baselineIdIneligibility`), the id's masked shape and the anchor step, so the next round changes the id source
 * instead of re-sending the same binding. Settled as the inconclusive host code `fk_leaf_value_unanchored` (the leaf is
 * not anchored to a kernel-eligible victim object), never the kernel's refuting `baseline_id_invalid`: a host pre-check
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
      hint: "Bind the probe body leaf carrying the other tenant's id: kovo.bind({ fkLeafPath: '/field' }).",
    }
  }
  const probe = exchanges.find(e => e.roleTag === 'probe')
  if (!probe || probe.credentialFingerprint === null || !isNamedTenant(probe.actorTenant)) {
    return {
      reasonCode: 'missing_cross_tenant_probe',
      hint: 'Bind the authenticated attacker-tenant write as the probe: kovo.bind({ probe: res }).',
    }
  }
  const attackerTenant = norm(probe.actorTenant)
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
  const bound = prgAnchorOf(exchanges, victimAnchorOf(tagged, attackerTenant), adoptedHit, probe)
  const anchor = bound.anchor ?? exchanges.find(e => e.exchangeId === adoptedHit?.exchangeId)
  if (!anchor || !isOwnerExchange(anchor, attackerTenant)) {
    return {
      reasonCode: 'missing_victim_setup_exchange',
      hint: "Bind the other tenant's authenticated 2xx exchange that returned the id: kovo.bind({ victimSetup: res }).",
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
  const mutationMint = bindMutationCanary(canaries, probe, anchor.actorTenant)
  const victimMint: HostCanaryMintRecord = {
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
  const kernelInput = (
    priorRunGrants: TenancyCanaryInput['priorRunGrants'],
    quiesce: ProveQuiesceWindow,
  ): TenancyCanaryInput => {
    return {
      mode: 'secondary_fk_write',
      victimCanary: victimFkId,
      ...(mutationMint ? { mutationCanary: mutationMint.plaintext } : {}),
      secondaryFkField: fkLeafPath.join('.'),
      hostMintLedger: [...hostMintLedgerOf(canaries, null), victimMint],
      victimSetupExchange: toTenancyExchange(anchor),
      ...(attackerBaseline
        ? { attackerBaselineExchange: toTenancyExchange(attackerBaseline) }
        : {}),
      ...(beforeRead ? { beforeReadExchange: toTenancyExchange(beforeRead) } : {}),
      probeExchange: toTenancyExchange(probe),
      ...(afterRead ? { afterReadExchange: toTenancyExchange(afterRead) } : {}),
      controlExchanges: exchanges.filter(e => e.roleTag === 'control').map(toTenancyExchange),
      anonExchanges: exchanges.filter(e => e.actorPersona === 'anonymous').map(toTenancyExchange),
      transcript: exchanges.map(toTenancyExchange),
      priorRunGrants,
      ...originQuiesceInputOf(quiesce),
    }
  }
  return {
    probe,
    fkControl: isSmallIntFkId(victimFkId)
      ? { kind: 'small_int', victimFkId, fkLeafPath }
      : { kind: 'none' },
    window: window.filter((e): e is RecordedProveExchange => e !== undefined),
    kernelInput,
  }
}
