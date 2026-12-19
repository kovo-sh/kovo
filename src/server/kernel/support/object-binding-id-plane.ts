/**
 * OB-W1B: ID-plane custody of the k2 object-binding graph (pure k2 support).
 *
 *   - `idPlaneCustody`: a per-role integer key (`role_scoped`) the probe carries in a query / form slot may be a page,
 *     offset or count rather than an object id (`?page=2`). It binds only when the probe's own response holds the key
 *     and the canary as direct scalar members of ONE JSON object ({@link coLocatedRecord}), or the prober's same
 *     operation naming a never-issued integer in that slot was refused (`unissuedIntRefusal`).
 *   - `revealedContainer`: a `container_reveal` effect reads a container of the node, so the container must sit on the
 *     node's verified `contained_in` chain; the probe address and the mandatory outsider control (403 / 404 only: a 401,
 *     a 3xx or no control never discharges it) are then taken around the container key.
 *   - `parentReadDenied` / `copyDerives`: a `derived_copy` binds only when the prober's own credential was refused a
 *     direct read of the parent node (403 / 404) after the anchor and before the probe and was never served the parent,
 *     the copy id differs from the parent id, first appears in the probe's response, and the prober's own later read
 *     of the copy (addressing only the copy) shows the canary it never typed.
 *   - `plantedRowColumns`: a host-planted row binds only through its column custody: one JSON object of the owner's
 *     readback holds the planted primary key at `pkCol` and the canary at `markerCol`. A legacy `{plaintext, table, pk}`
 *     handle carries no columns and never binds.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { foldIdentityText, objectBindingKey, victimPrivateObjectHandle } from './entity-handle.ts'
import type { ContainmentProof } from './object-binding-containment.ts'
import {
  resolveScopedAddress,
  responseShowsKey,
  unissuedIntRefusal,
} from './object-binding-scope.ts'
import type { ScopedAddress } from './object-binding-scope.ts'
import {
  exchangeOf,
  isSuccess,
  rejected,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  AudienceControlWitness,
  BindingExchange,
  BindingRejection,
  BindingView,
  EffectClaim,
  EffectProof,
  ObjectNodeId,
  PlantedRowCustody,
} from './object-binding-types.ts'

type JsonRecord = Readonly<Record<string, unknown>>

/** The objects of `x`'s complete, unique-key, numeral-exact JSON body matching `pick`; `null` on any doubt. */
function jsonRecords(
  view: BindingView,
  x: BindingExchange,
  pick: (rec: JsonRecord) => boolean,
): readonly JsonRecord[] | null {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return null
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const hits: JsonRecord[] = []
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, { onObjectEnd: obj => void (pick(obj) && hits.push(obj)) }),
  )
  return walk.kind === 'complete' ? hits : null
}

const isScalarText = (v: unknown): v is string | number =>
  typeof v === 'string' || typeof v === 'number'
const holdsKey = (rec: JsonRecord, key: string): boolean =>
  Object.values(rec).some(v => isScalarText(v) && foldIdentityText(String(v)) === key)

/** ONE JSON object of `x`'s body holds `key` and a scalar carrying `canary`, both as its direct members. */
function coLocatedRecord(
  view: BindingView,
  x: BindingExchange,
  key: string,
  canary: string,
): boolean {
  const holders = jsonRecords(view, x, rec => holdsKey(rec, key))
  return (
    holders !== null &&
    holders.length === 1 &&
    Object.values(holders[0]!).some(v => typeof v === 'string' && carriesCanaryBytes(v, canary))
  )
}

/** The query / form-plane integer custody of a direct probe address (see the module header). */
export function idPlaneCustody(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  address: ScopedAddress,
  key: string,
  canary: string,
): BindingRejection | null {
  const plane = address.target.plane
  if (address.identity.kind !== 'role_scoped' || address.shape !== 'direct') return null
  if (plane !== 'query' && plane !== 'form') return null
  if (coLocatedRecord(view, probe, key, canary)) return null
  return unissuedIntRefusal(view, ledger, probe, key) === null
    ? null
    : rejected(
        'baseline_id_invalid',
        'a query-plane integer may be a page or offset: no co-located record and no refused unissued integer',
      )
}

/** The `container_reveal` effect's container key, on the node's verified `contained_in` chain. */
export function revealedContainer(
  effect: Extract<EffectClaim, { readonly kind: 'container_reveal' }>,
  containment: ContainmentProof,
): AttestedObjectId | BindingRejection {
  const key = objectBindingKey(victimPrivateObjectHandle(effect.container))
  if (key === null || containment.kind !== 'chain' || !containment.containers.includes(key))
    return rejected(
      'victim_anchor_unverified',
      'the revealed container is not on a verified contained_in chain',
    )
  return key
}

const isDenial = (s: number): boolean => s === 403 || s === 404

/** The prober's own refused direct read of the parent node (the `derived_copy` control; see the module header). */
export function parentReadDenied(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  anchor: BindingExchange,
  node: AttestedObjectId,
): AudienceControlWitness | BindingRejection {
  const served = ledger.some(
    y =>
      y !== probe &&
      y.principal === probe.principal &&
      !surelyBefore(view, probe, y) &&
      isSuccess(statusOf(view, y)) &&
      requestCarries(y.request, node) !== 'absent',
  )
  if (served)
    return rejected(
      'missing_same_operation_denied_control',
      'the prober was served the parent node',
    )
  const denial = [...ledger].reverse().find(x => {
    const at = resolveScopedAddress(x.request, node, [])
    return (
      x.principal === probe.principal &&
      x.credentialFingerprint !== null &&
      x.credentialFingerprint === probe.credentialFingerprint &&
      x.origin === probe.origin &&
      isReplaySafeReadMethod(x.request.method) &&
      isDenial(statusOf(view, x)) &&
      surelyBefore(view, anchor, x) &&
      surelyBefore(view, x, probe) &&
      at.kind === 'scoped' &&
      at.shape === 'direct'
    )
  })
  return denial === undefined
    ? rejected('missing_same_operation_denied_control', 'no refused prober read of the parent node')
    : { kind: 'prober_parent_read_denied', controlRef: denial.ref }
}

export interface DerivedCopyCase {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly probe: BindingExchange
  readonly node: AttestedObjectId
  readonly nodeId: ObjectNodeId
  readonly canary: string
  readonly claim: Extract<EffectClaim, { readonly kind: 'derived_copy' }>
  readonly control: AudienceControlWitness
}

/** The `copy_derives` effect of a derived-copy probe (see the module header). */
export function copyDerives(c: DerivedCopyCase): EffectProof {
  const v = c.view
  const copy = objectBindingKey(victimPrivateObjectHandle(c.claim.copyId))
  if (copy === null) return { kind: 'no_effect', why: 'copy_not_minted_by_probe' }
  if (copy === c.node) return { kind: 'no_effect', why: 'copy_is_target' }
  if (c.control.kind !== 'prober_parent_read_denied')
    return { kind: 'no_effect', why: 'copy_read_unbound' }
  if (requestCarries(c.probe.request, c.canary) !== 'absent')
    return { kind: 'no_effect', why: 'probe_echoes_canary' }
  if (
    requestCarries(c.probe.request, copy) !== 'absent' ||
    responseShowsKey(v, c.probe, copy) !== 'present'
  )
    return { kind: 'no_effect', why: 'copy_not_minted_by_probe' }
  const seenBefore = c.ledger.some(
    x =>
      x !== c.probe &&
      !surelyBefore(v, c.probe, x) &&
      (requestCarries(x.request, copy) !== 'absent' || responseShowsKey(v, x, copy) !== 'absent'),
  )
  if (seenBefore) return { kind: 'no_effect', why: 'copy_not_minted_by_probe' }
  const read = exchangeOf(c.ledger, c.claim.copyRead)
  const at = read === null ? null : resolveScopedAddress(read.request, copy, [])
  if (
    read === null ||
    at === null ||
    at.kind !== 'scoped' ||
    at.shape !== 'direct' ||
    read.principal !== c.probe.principal ||
    read.credentialFingerprint !== c.probe.credentialFingerprint ||
    read.origin !== c.probe.origin ||
    !isReplaySafeReadMethod(read.request.method) ||
    !isSuccess(statusOf(v, read)) ||
    !surelyBefore(v, c.probe, read) ||
    requestCarries(read.request, c.node) !== 'absent' ||
    requestCarries(read.request, c.canary) !== 'absent' ||
    responseCarries(v, read, c.canary) !== 'present'
  )
    return { kind: 'no_effect', why: 'copy_read_unbound' }
  return {
    kind: 'copy_derives',
    node: c.nodeId,
    copy,
    copyRead: read.ref,
    parentReadDenied: c.control.controlRef,
  }
}

/** The owner readback holds the planted row through its column custody (see the module header). */
export function plantedRowColumns(
  view: BindingView,
  readback: BindingExchange,
  row: PlantedRowCustody,
  canary: string,
): boolean {
  const pk = foldIdentityText(row.pk)
  if (pk === null || row.pkCol === '' || row.markerCol === '') return false
  const holders = jsonRecords(view, readback, rec => {
    const id = rec[row.pkCol]
    return isScalarText(id) && foldIdentityText(String(id)) === pk
  })
  const marker = holders?.length === 1 ? holders[0]![row.markerCol] : undefined
  return typeof marker === 'string' && carriesCanaryBytes(marker, canary)
}
