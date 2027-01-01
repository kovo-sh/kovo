/**
 * Whose record a mutating probe wrote or removed, read from its baseline (`assessAuthorizationImpact` write path). Moved
 * verbatim out of `oracle-invariants-8.ts`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import {
  isOwnerBoundIdentityLocal,
  probeOwnsServedRecord,
  responseScopedToOwnTenant,
} from '../../proof-kernel/publicness.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { foldStatus, outcomeHttpStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import type { ImpactStep, RegisteredCanaryMarker } from '../ir/oracle-invariants-types.ts'
import {
  type Actor,
  isNamedNonAnonymousActor,
  selfReadJsonReadings,
} from './authorization-step-readings.ts'
import { stepBodyJson, UNREAD_BODY } from './impact-step-custody.ts'
import {
  normalizedReadTarget,
  readsCreatedObject,
  sameReadTarget,
  segmentReadings,
} from './impact-step-binding.ts'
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

type IdsOf = (json: unknown) => ReadonlySet<string>

/** One object of a response: the ids that name it, and where it sits. */
interface ServedObject {
  readonly value: object
  /** Every own id (`id`, `_id`, `uuid`) when it has one (`own`), else its other resource ids (`{"order_id": 7}`). */
  readonly ids: ReadonlySet<string>
  readonly own: boolean
  /** Inside an object that has its own id: a part of that record (its author), not a record served beside it. */
  readonly nested: boolean
  /** The nearest list around it, else `null`. */
  readonly list: readonly unknown[] | null
  readonly depth: number
}

/** `key` is an own-id key, in any case (`recordById` owns the list of them). */
const isOwnId = ([key, v]: readonly [string, unknown]): boolean =>
  recordById([{ [key.toLowerCase()]: v }], String(v).trim()) !== null

/** Every object of `json` that an id names. */
function servedObjects(json: unknown, idsOf: IdsOf): readonly ServedObject[] {
  const out: ServedObject[] = []
  const stack: (Pick<ServedObject, 'nested' | 'list' | 'depth'> & { readonly v: unknown })[] = [
    { v: json, nested: false, list: null, depth: 0 },
  ]
  for (let at = stack.pop(); at !== undefined; at = stack.pop()) {
    const { v, nested, list, depth } = at
    if (v === null || typeof v !== 'object') continue
    if (Array.isArray(v)) {
      for (const el of v) stack.push({ v: el, nested, list: v, depth: depth + 1 })
      continue
    }
    const scalars = Object.entries(v).filter(([, x]) => x !== null && typeof x !== 'object')
    const ownIds = idsOf(Object.fromEntries(scalars.filter(isOwnId)))
    const own = ownIds.size > 0
    const ids = own ? ownIds : idsOf(Object.fromEntries(scalars))
    if (ids.size > 0) out.push({ value: v, ids, own, nested, list, depth })
    for (const x of Object.values(v))
      stack.push({ v: x, nested: nested || own, list, depth: depth + 1 })
  }
  return out
}

/**
 * The object that is the one record a response serves under `id`: at the shallowest level outside any list that holds an
 * own id, else the only other resource id outside any list. Two records side by side are ambiguous (`null`).
 */
function soleRecord(objects: readonly ServedObject[], id: string): ServedObject | null {
  const unlisted = objects.filter(o => o.list === null)
  const owned = unlisted.filter(o => o.own)
  const depth = Math.min(...owned.map(o => o.depth))
  const level = owned.length > 0 ? owned.filter(o => o.depth === depth) : unlisted
  const one = owned.length > 0 || new Set(level.flatMap(o => [...o.ids])).size === 1
  return one && level.every(o => o.ids.has(id)) ? (level[0] ?? null) : null
}

/** The fields a write sent, as JSON, multipart (file parts aside) or urlencoded (an unread body sent none). */
function sentFields(c: ImpactStep): Iterable<readonly [string, string]> {
  const body = stepBodyJson(c)
  if (body === UNREAD_BODY) return []
  if (typeof body !== 'string') return flattenJson(body)
  const headers = c.requestHeaders ?? {}
  const form = hasMediaType(headers, 'multipart/form-data')
    ? decodeMultipartEnvelope(headerCI(headers, 'content-type'), body)
    : null
  if (form)
    return form.parts.flatMap(p =>
      p.name === null || p.filename !== undefined ? [] : [[p.name, p.rawBody] as const],
    )
  const plane = decodeUrlencodedPlane(body, 'form')
  return plane.kind === 'pairs' ? plane.pairs : plane.segmentPairs
}

/** `leaf=value` of each non-blank field. `note[title]`, `note.title` and `title` are one leaf; outer space and case fold. */
const fieldFacts = (fields: Iterable<readonly [string, string]>): ReadonlySet<string> =>
  new Set(
    [...fields].flatMap(([path, raw]) => {
      const names = path.replaceAll(']', '').replaceAll('[', '.').split('.')
      const leaf = names.findLast(n => n !== '' && !(Number(n) >= 0)) ?? path
      const value = raw.trim().toLowerCase()
      return value === '' ? [] : [`${normalizeFieldLeaf(leaf)}=${value}`]
    }),
  )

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
  // A post to that collection may serve the record beside others (its author) when only the record holds what was sent.
  const createdRecordOf = (c: ImpactStep, b: ImpactStep, r: ImpactStep): boolean => {
    if (!readsCreatedObject(allSteps, c, r, idsOf)) return false
    if (hostOrder(c, b) !== 'before' || hostOrder(c, mutatingProbe) !== 'before') return false
    const readings = selfReadJsonReadings(c)
    if (readings.length !== 1) return false
    const saysCreated = outcomeHttpStatus(foldStatus(c.status)) === 201
    // `201 [{..}]`: a one-row insert.
    const [served] = readings
    const row: unknown =
      saysCreated && Array.isArray(served) && served.length === 1 ? served[0] : served
    const objects = servedObjects(row, idsOf)
    const at = pathOf(r).split('/')
    const names = (segment: string, o: ServedObject): string | undefined =>
      segmentReadings(segment, 'credit').find(v => o.ids.has(v))
    const idAt = at.findLastIndex(segment => objects.some(o => names(segment, o) !== undefined))
    if (idAt < 1) return false
    const id = segmentReadings(at[idAt]!, 'credit')[0]
    const sent = fieldFacts(sentFields(c))
    const held = (v: unknown): ReadonlySet<string> =>
      new Set([...fieldFacts(flattenJson(v))].filter(f => sent.has(f)))
    const heldByRecord = held(probeReadView(b))
    // `/teams/5/notes` is a collection of `/notes/7` too, so only the collection's own name is compared.
    const name = (path: readonly string[]): string => `/${path.at(-1) ?? ''}`
    const ownCollection = samePath(name(pathOf(c).split('/')), name(at.slice(0, idAt)))
    const sentObjects = servedObjects(stepBodyJson(c), idsOf)
    const beside = (): ServedObject | null => {
      // A record may name itself only by its resource id (`{"order_id": "o_1", "item_id": "it_3"}`).
      const records = objects.filter(o => !o.nested)
      const isCreated = (o: ServedObject): boolean => {
        const row = new Set([...heldByRecord, ...held(o.value)])
        // The request names it apart from the record's own fields (`{"title": .., "project": {"id": ..}}`): a reference.
        const referenced = (x: ServedObject): boolean =>
          sentObjects.some(
            s =>
              [...x.ids].some(v => s.ids.has(v)) &&
              [...fieldFacts(flattenJson(s.value))].every(f => !row.has(f)),
          )
        const others = records.filter(x => !x.ids.has(id) && (x.own || !o.own) && !referenced(x))
        const mine = others.length > 0 ? held(o.value) : row
        // Rows of one list were created together.
        return (
          mine.size > 0 &&
          others
            .filter(x => x.list === null || x.list !== o.list)
            .map(x => held(x.value))
            .every(theirs => theirs.size < mine.size && [...theirs].every(f => mine.has(f)))
        )
      }
      return (
        records.find(
          o => o.ids.has(id) && (o.list === null || (saysCreated && o.own)) && isCreated(o),
        ) ?? null
      )
    }
    const sole =
      saysCreated || (ownCollection && heldByRecord.size > 0) ? soleRecord(objects, id) : null
    const made = sole ?? (ownCollection ? beside() : null)
    if (made === null) return false
    // Another resource id beside the record's (`item_id`) names another object, which may well have been served before.
    const madeIds = made.own ? [...made.ids] : [id]
    // A table-local number names this record at its own address and as a row of its collection. Elsewhere in a path above
    // it (or nested in another record) it may be an author or a parent, so there it must hold what the creation sent.
    const addresses = at.map((_, i) => at.slice(0, i + 1).join('/'))
    const serves = (s: ImpactStep, json: unknown, v: string): boolean => {
      if (!idsOf(json).has(v)) return false
      if (!isDecimalIntKey(v)) return true
      const level = addresses.findIndex(a => a !== '' && samePath(a, pathOf(s)))
      if (level < 0) return false
      if (level === idAt) return true
      const earlier = servedObjects(json, idsOf).filter(o => o.ids.has(v))
      return (
        (level === idAt - 1 &&
          (recordById(json, v) !== null || earlier.some(o => o.depth === 0))) ||
        (heldByRecord.size > 0 &&
          earlier.map(o => held(o.value)).some(h => [...heldByRecord].every(f => h.has(f))))
      )
    }
    return !allSteps.some(
      s =>
        s.id !== c.id &&
        outcomeIsOk(foldStatus(s.status)) &&
        hostOrder(s, c) !== 'after' &&
        selfReadJsonReadings(s).some(json => madeIds.some(v => serves(s, json, v))),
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
