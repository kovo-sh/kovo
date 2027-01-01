/**
 * Whose record a mutating probe wrote or removed, read from its baseline (`assessAuthorizationImpact` write path). Moved
 * verbatim out of `oracle-invariants-8.ts`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import {
  isOwnerBoundIdentityLocal,
  probeOwnsServedRecord,
  responseScopedToOwnTenant,
} from '../../proof-kernel/publicness.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import { foldStatus, outcomeHttpStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import type { ImpactStep, RegisteredCanaryMarker } from '../ir/oracle-invariants-types.ts'
import {
  type Actor,
  isNamedNonAnonymousActor,
  selfReadJsonReadings,
} from './authorization-step-readings.ts'
import { stepBodyJson, UNREAD_BODY } from './impact-step-custody.ts'
import { normalizedReadTarget, readsCreatedObject, sameReadTarget } from './impact-step-binding.ts'
import {
  actorsAreCrossTenant,
  actorTenants,
  isPriceField,
  isProtectedField,
  isUnknownDerivedPrincipal,
  matchRegisteredCanary,
  normalizeFieldLeaf,
} from './oracle-invariants-1.ts'
import { impactHostOrder, recordById } from './readback-record-binding.ts'

export interface WriteRecordOwnership {
  /** The baseline record is the probe's own (own tenant, own handle, or no persona but its own). */
  readonly ownTenantBaseline: (b: ImpactStep) => boolean
  /** The removed record provably belonged to a peer (`cross`: a peer of another tenant). */
  readonly removedRecordOwnedByPeer: (b: ImpactStep | null, cross: boolean) => boolean
}

/** The own id of one object, read as the one row of a collection (`recordById`); `null`: none. */
const ownIdOf = (v: unknown, idsOf: (json: unknown) => ReadonlySet<string>): string | null =>
  v === null || typeof v !== 'object' || Array.isArray(v)
    ? null
    : ([...idsOf(v)].find(id => recordById([v], id) !== null) ?? null)

/** The `[path, value]` fields a write sent, as JSON or as a form (an unread body sent none). */
function sentFields(c: ImpactStep): readonly (readonly [string, string])[] {
  const body = stepBodyJson(c)
  if (body === UNREAD_BODY) return []
  if (typeof body !== 'string') return [...flattenJson(body)]
  const form = parseDecodedFormUrlEncodedPlane(body)
  return form.kind === 'unique' ? form.entries : []
}

/**
 * The id of the one record a creation response serves: the only own id at the shallowest level that holds one (through
 * envelopes, never through a list), else its only resource id (`{"order_id": 7}`). Two records side by side are ambiguous.
 */
function servedRecordId(
  json: unknown,
  idsOf: (json: unknown) => ReadonlySet<string>,
): string | null {
  const members = (v: unknown): unknown[] =>
    v !== null && typeof v === 'object' && !Array.isArray(v) ? Object.values(v) : []
  for (let level: unknown[] = [json]; level.length > 0; level = level.flatMap(members)) {
    const own = new Set(level.map(v => ownIdOf(v, idsOf)).filter(id => id !== null))
    if (own.size > 0) return own.size === 1 ? [...own][0]! : null
  }
  const ids = [...idsOf(json)]
  const listed = [...flattenJson(json).keys()].some(k => k.includes('['))
  return ids.length === 1 && !listed ? ids[0]! : null
}

/** A target's path, query dropped. */
const pathOf = (s: ImpactStep): string => normalizedReadTarget(s).split('?')[0]!
/** The two paths are one target. */
const samePath = (a: string, b: string): boolean =>
  sameReadTarget({ pathAndQuery: a }, { pathAndQuery: b })

export function writeRecordOwnership(args: {
  readonly steps: readonly ImpactStep[]
  readonly allSteps: readonly ImpactStep[]
  readonly mutatingProbe: ImpactStep
  readonly resourceTenant: string | null
  readonly hostCanaries: ReadonlyArray<string | RegisteredCanaryMarker> | null
  /** The caller's resource-id extractor (`resourceIdsInJson`). */
  readonly idsOf: (json: unknown) => ReadonlySet<string>
  readonly probeReadView: (r: ImpactStep) => unknown
}): WriteRecordOwnership {
  const { steps, allSteps, mutatingProbe, resourceTenant, hostCanaries, idsOf, probeReadView } =
    args
  // c60-36ccd3e148: the baseline record carries the probe's own handle/tenant and no other recorded persona identity
  // (host persona values, never field names), whoever the reader is: the probe's own record, not principal_b's.
  const ids = (a: Actor) => [a.handle?.toLowerCase() ?? '', ...actorTenants(a)].filter(Boolean)
  const mine = new Set(ids(mutatingProbe.actor))
  const personas = new Set(allSteps.flatMap(s => ids(s.actor)))
  // c60-9cadf70954 (pmr-bb43d312fe7f): a keyed field binds the record; a scalar list item (a share list) only grants.
  const leafValues = (b: ImpactStep, scope: 'keyed' | 'protected' | 'all'): string[] =>
    [...flattenJson(probeReadView(b)).entries()]
      .filter(([k]) => scope === 'all' || !k.endsWith(']'))
      .filter(([k]) => scope !== 'protected' || isProtectedField(k))
      .map(([, v]) => v.trim().toLowerCase())
  // recall-62d47746f7 / p0-2807e73a30: list items stand in for the record's identity only when no keyed field names
  // a persona and no protected keyed owner-identity field carries an opaque (non-persona, non-literal) value: a list
  // naming only the probe beside an opaque owner is a grant on a foreign record, a lone list naming only the probe is
  // the probe's own. A protected non-identity leaf (`visibility`, `role`, `price_cents`) is no owner (r305 review).
  const literal = (v: string) => v === '' || v === 'null' || v === 'true' || v === 'false'
  const ownerIdentityLeaf = (k: string, v: string): boolean =>
    !k.endsWith(']') &&
    isProtectedField(k) &&
    isOwnerBoundIdentityLocal(k.split('.').pop() ?? '', v, undefined, null)
  const ownTenantBaseline = (b: ImpactStep): boolean => {
    const asProbe: ImpactStep = { ...b, actor: mutatingProbe.actor, json: probeReadView(b) }
    const keyedWho = leafValues(b, 'keyed').filter(v => personas.has(v))
    const opaqueOwner = [...flattenJson(probeReadView(b)).entries()].some(([k, raw]) => {
      const v = raw.trim().toLowerCase()
      return ownerIdentityLeaf(k, v) && !literal(v) && !personas.has(v)
    })
    const who =
      keyedWho.length > 0 || opaqueOwner
        ? keyedWho
        : leafValues(b, 'all').filter(v => personas.has(v))
    return (
      responseScopedToOwnTenant(asProbe, steps, resourceTenant) ||
      probeOwnsServedRecord(asProbe, steps) ||
      (who.length > 0 && who.every(v => mine.has(v)))
    )
  }
  const transcript = allSteps.slice(steps.length)
  const hostOrder = impactHostOrder({ steps, allTranscriptSteps: transcript })
  // c60-cc9e385c17: a 2xx POST that returns the id may be a search or a lookup. It created the record `r` addresses only
  // when it serves that one record, the host places it before the baseline and the probe, and no earlier response served
  // the record. A `201` says so itself; another 2xx must post to the record's own collection a value the record holds.
  const createdRecordOf = (c: ImpactStep, b: ImpactStep, r: ImpactStep): boolean => {
    if (!readsCreatedObject(allSteps, c, r, idsOf)) return false
    const readings = selfReadJsonReadings(c)
    if (readings.length !== 1) return false
    const saysCreated = outcomeHttpStatus(foldStatus(c.status)) === 201
    // `201 [{..}]`: a one-row insert.
    const [served] = readings
    const row: unknown =
      saysCreated && Array.isArray(served) && served.length === 1 ? served[0] : served
    const id = servedRecordId(row, idsOf)
    const at = pathOf(r).split('/')
    const idAt = id === null ? -1 : at.lastIndexOf(id)
    if (id === null || idAt < 1) return false
    if (hostOrder(c, b) !== 'before' || hostOrder(c, mutatingProbe) !== 'before') return false
    if (!saysCreated) {
      const held = new Map(
        [...flattenJson(probeReadView(b))].map(([k, v]) => [normalizeFieldLeaf(k), v]),
      )
      // `/teams/5/notes` is a collection of `/notes/7` too, so only the collection's own name is compared.
      const name = (path: readonly string[]): string => `/${path.at(-1) ?? ''}`
      if (!samePath(name(pathOf(c).split('/')), name(at.slice(0, idAt)))) return false
      if (!sentFields(c).some(([k, v]) => v.trim() !== '' && held.get(normalizeFieldLeaf(k)) === v))
        return false
    }
    // A table-local number names this record only at its own address or in a collection above it.
    const addresses = at.map((_, i) => at.slice(0, i + 1).join('/')).filter(Boolean)
    const namesRecord = (s: ImpactStep): boolean =>
      !isDecimalIntKey(id) || addresses.some(a => samePath(a, pathOf(s)))
    return !allSteps.some(
      s =>
        s.id !== c.id &&
        outcomeIsOk(foldStatus(s.status)) &&
        hostOrder(s, c) !== 'after' &&
        selfReadJsonReadings(s).some(json => idsOf(json).has(id)) &&
        namesRecord(s),
    )
  }
  // c60-9cadf70954: a removal readback (2xx -> 404/410, or a 200 collection without the row) shows only that a record
  // its reader could see is gone. It binds an owner only by host provenance: created in-run by another principal or,
  // cross-tenant, a tenant-attributed host canary or a protected keyed field naming a foreign persona / tenant with no
  // protected probe value and every other protected keyed leaf a persona, never beside a keyed probe identity. Opaque
  // owners fail closed: an opaque `account_id` / `org_id` may be the probe's own (pmr-e8058747abff). Only a typed
  // price leaf (`isPriceField`: `amount_cents`) is never an owner (recall-14804836f9). c60-5f8a77e32f: a peer
  // handle in an unprotected field (`updated_by`, `share.with`) is a mention, not ownership. p0-0898b97ffd: same-tenant,
  // only in-run creation binds.
  const removedRecordOwnedByPeer = (b: ImpactStep | null, cross: boolean): boolean => {
    if (!b) return false
    const keyed = new Set(leafValues(b, 'keyed'))
    const owners = new Set(leafValues(b, 'protected'))
    const peer = (a: Actor): boolean =>
      isNamedNonAnonymousActor(a) &&
      !isUnknownDerivedPrincipal(a) &&
      a.handle!.trim().toLowerCase() !== mutatingProbe.actor.handle?.trim().toLowerCase() &&
      (!cross || actorsAreCrossTenant(a, mutatingProbe.actor))
    const named = cross
      ? allSteps
          .map(s => s.actor)
          .filter(a => peer(a) && owners.has(a.handle!.trim().toLowerCase()))
      : []
    const foreignTenant =
      cross &&
      allSteps.some(s => [...actorTenants(s.actor)].some(t => owners.has(t) && !mine.has(t)))
    const canary =
      cross &&
      [...flattenJson(probeReadView(b)).values()].some(v => {
        const t = matchRegisteredCanary(v, hostCanaries)?.tenant?.trim().toLowerCase()
        return Boolean(t) && !mine.has(t!)
      })
    // A collection readback never addresses the row; the removed row is the probe target's record, so bind its path.
    const creators = allSteps
      .filter(c => peer(c.actor) && [b, mutatingProbe].some(r => createdRecordOf(c, b, r)))
      .map(c => c.actor)
    const created = creators.length > 0
    // recall-06ed16e978: same-tenant, the tenant label the probe shares with the in-run creator names every persona of
    // that tenant, not the probe; the probe's own handle is never excused.
    const excused = cross ? named : creators
    const probeNamed = [...mine].some(
      v => keyed.has(v) && !excused.some(a => actorTenants(a).has(v)),
    )
    const label =
      (named.length > 0 || foreignTenant) &&
      [...owners].every(v => !mine.has(v)) &&
      [...flattenJson(probeReadView(b))].every(
        ([k, raw]) =>
          k.endsWith(']') ||
          !isProtectedField(k) ||
          isPriceField(k) ||
          personas.has(raw.trim().toLowerCase()),
      )
    return !probeNamed && (label || canary || created)
  }
  return { ownTenantBaseline, removedRecordOwnedByPeer }
}
