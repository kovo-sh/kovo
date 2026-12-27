/**
 * Whose record a mutating probe wrote or removed, read from its baseline (`assessAuthorizationImpact` write path). Moved
 * verbatim out of `oracle-invariants-8.ts`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { flattenJson } from '../../proof-kernel/reflection.ts'
import {
  isOwnerBoundIdentityLocal,
  probeOwnsServedRecord,
  responseScopedToOwnTenant,
} from '../../proof-kernel/publicness.ts'
import type { ImpactStep, RegisteredCanaryMarker } from '../ir/oracle-invariants-types.ts'
import { type Actor, isNamedNonAnonymousActor } from './authorization-step-readings.ts'
import { readsCreatedObject } from './impact-step-binding.ts'
import {
  actorsAreCrossTenant,
  actorTenants,
  isPriceField,
  isProtectedField,
  isUnknownDerivedPrincipal,
  matchRegisteredCanary,
} from './oracle-invariants-1.ts'

export interface WriteRecordOwnership {
  /** The baseline record is the probe's own (own tenant, own handle, or no persona but its own). */
  readonly ownTenantBaseline: (b: ImpactStep) => boolean
  /** The removed record provably belonged to a peer (`cross`: a peer of another tenant). */
  readonly removedRecordOwnedByPeer: (b: ImpactStep | null, cross: boolean) => boolean
}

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
      .filter(
        c =>
          peer(c.actor) && [b, mutatingProbe].some(r => readsCreatedObject(allSteps, c, r, idsOf)),
      )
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
