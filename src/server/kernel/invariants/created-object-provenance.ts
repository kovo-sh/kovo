/**
 * c60-68c21e90c7: the in-run creation veto of the authorization assessors. A peer's 403 on an object the probe's own
 * principal created in this run is the app working, so it proves no role or tenant gate the probe crossed.
 *
 * Veto polarity throughout: the creation counts unless host order proves it came after the target, and the transcript
 * window is read in host order only (a transcript-only creation has no citation position).
 *
 * recall-7a9366c757 / recall-38f9679a0c: an object a peer was provably served first is not the prober's creation, and the
 * prober's own object that embeds a peer's secret from a source it was refused is still a disclosure.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isAnonymousActor, stepBodyAmbiguous } from '../../proof-kernel/publicness.ts'
import { evaluateOriginParity, flattenJson } from '../support/origin-and-body-primitives.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from '../support/typed-outcome.ts'
import type { ImpactStep, StructuredSecretFingerprint } from '../ir/oracle-invariants-types.ts'
import {
  anonymousServedSameTarget,
  selfReadJsonReadings,
  shareTenantOrBothUntenanted,
  stepServesSubstantiveData,
} from './authorization-step-readings.ts'
import {
  type HostOrderOf,
  pathAddressesResource,
  requestMayNameId,
  sameImpactPrincipal,
  sameImpactTarget,
  stepMayNameId,
} from './impact-step-binding.ts'
import { isReadMethod, isUnknownDerivedPrincipal, stepMayMutate } from './oracle-invariants-1.ts'

/** The caller's object-id readers, injected so this leaf never imports the assessor modules that import it. */
export interface ObjectIdReaders {
  /** Every resource id a JSON value carries (`resourceIdsInJson`). */
  readonly idsOf: (json: unknown) => ReadonlySet<string>
  /** The own root id of one record (`rootOwnId`). */
  readonly rootId: (json: unknown) => string | null
  /** The request target names one object, not a collection or page (`isObjectScopedRequest`). */
  readonly objectScoped: (target: { readonly pathAndQuery: string }) => boolean
}

/** The readers `embeddedDeniedPeerSecret` also needs, injected for the same reason. */
export interface EmbeddedSecretReaders extends ObjectIdReaders {
  /** The field leaf names secret material (`SAME_TENANT_SECRET_FIELD_RE`). */
  readonly secretField: (leaf: string) => boolean
  /** A body-sourced, non-rotating secret fingerprint (`isEligibleSecretFingerprint`). */
  readonly eligibleFingerprint: (fp: StructuredSecretFingerprint) => boolean
}

const decodeSegment = (segment: string): string => {
  try {
    return decodeURIComponent(segment)
  } catch (err) {
    if (err instanceof URIError) return segment // an undecodable segment is compared as sent
    throw err
  }
}

const pathSegments = (path: string): readonly string[] =>
  path.split('/').filter(Boolean).map(decodeSegment)
/** Decoded path segments of a request target (query and fragment dropped). */
const segmentsOf = (target: string | undefined): readonly string[] =>
  pathSegments((target ?? '').split('?')[0]!.split('#')[0]!)
/** Decoded path segments of a `Location` value, absolute or relative. */
const locationSegments = (value: string): readonly string[] => {
  const base = 'http://location.invalid'
  return URL.canParse(value, base) ? pathSegments(new URL(value, base).pathname) : []
}
const targetSegments = (s: ImpactStep): readonly string[] => segmentsOf(s.pathAndQuery ?? s.route)
const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((seg, i) => seg === b[i])
const startsWithSegments = (a: readonly string[], prefix: readonly string[]): boolean =>
  prefix.length > 0 && prefix.length <= a.length && prefix.every((seg, i) => seg === a[i])

/** The object id a creation's `Location` / `Content-Location` names: a 2xx's last segment, else only an id-like one. */
function locationIds(w: ImpactStep, ids: ObjectIdReaders): readonly string[] {
  return Object.entries(w.responseHeaders ?? {}).flatMap(([name, value]) => {
    const header = name.trim().toLowerCase()
    if (header !== 'location' && header !== 'content-location') return []
    const segments = locationSegments(value)
    const id = segments.at(-1)
    if (id === undefined) return []
    // A redirect that names a page (`POST /login` -> `/admin`) created nothing.
    const idLike = ids.objectScoped({ pathAndQuery: `/${segments.slice(-2).join('/')}` })
    return outcomeIsOk(foldStatus(w.status)) || idLike ? [id] : []
  })
}

/** Every object id the step's response names, over every reading of its body. */
const servedIds = (w: ImpactStep, ids: ObjectIdReaders): ReadonlySet<string> =>
  new Set([
    ...selfReadJsonReadings(w).flatMap(json => [...ids.idsOf(json)]),
    ...locationIds(w, ids),
  ])

/** The write may have been accepted (a 4xx never creates). */
const mayHaveLanded = (w: ImpactStep): boolean =>
  stepMayMutate(w) && !outcomeIsClientRejection(foldStatus(w.status))

/** `w` posts to the collection that holds `id` on the target's path (`/notes` for `/notes/1001`). */
function writesTargetCollection(w: ImpactStep, target: ImpactStep, id: string): boolean {
  const at = targetSegments(target)
  const idAt = at.lastIndexOf(id)
  return sameSegments(targetSegments(w), idAt < 0 ? at : at.slice(0, idAt))
}

/** Own ids of the records a collection response lists: the array itself or the one array it wraps, never a foreign key. */
const listedRecordIds = (json: unknown, ids: ObjectIdReaders): readonly (string | null)[] => {
  if (Array.isArray(json)) return json.map(ids.rootId)
  const lists = json && typeof json === 'object' ? Object.values(json).filter(Array.isArray) : []
  return lists.length === 1 ? lists[0]!.map(ids.rootId) : []
}

/** `p` was served the record `id` on the target's own resource path, or listed in the target's own collection. */
function servedTargetObject(
  p: ImpactStep,
  target: ImpactStep,
  id: string,
  ids: ObjectIdReaders,
): boolean {
  if (!outcomeIsOk(foldStatus(p.status)) || !stepServesSubstantiveData(p)) return false
  if (writesTargetCollection(p, target, id))
    return selfReadJsonReadings(p).some(json => listedRecordIds(json, ids).includes(id))
  const at = targetSegments(target)
  const idAt = at.lastIndexOf(id)
  return (
    idAt >= 0 &&
    startsWithSegments(targetSegments(p), at.slice(0, idAt + 1)) &&
    servedIds(p, ids).has(id)
  )
}

/** A delete of `id` may have landed between `p` and `w`, so `w` may have minted the freed id again. */
const mayBeRemovedBetween = (
  window: readonly ImpactStep[],
  p: ImpactStep,
  w: ImpactStep,
  id: string,
  hostOrder: HostOrderOf<ImpactStep>,
): boolean =>
  window.some(
    s =>
      s.method.toUpperCase() === 'DELETE' &&
      mayHaveLanded(s) &&
      targetSegments(s).at(-1) === id &&
      hostOrder(s, p) !== 'before' &&
      hostOrder(w, s) !== 'before',
  )

/**
 * The target's object is `id`: its path names it, or an argument does where the path names no other object (attaching
 * one's own note to `/projects/2002` acts on the project), or on the very collection `w` wrote.
 */
function targetNamesId(
  target: ImpactStep,
  w: ImpactStep,
  id: string,
  ids: ObjectIdReaders,
): boolean {
  if (pathAddressesResource(target.pathAndQuery ?? target.route, id)) return true
  const at = targetSegments(target)
  return (
    (sameSegments(at, targetSegments(w)) ||
      !ids.objectScoped({ pathAndQuery: `/${at.join('/')}` })) &&
    requestMayNameId(target, id, ids.idsOf)
  )
}

/**
 * True when the target acts on an object its own principal created in this run: an accepted write by that principal, not
 * provably after the target, minted an id the target addresses, or the whole served record is so minted. `window` is the
 * full host transcript (else the cited steps).
 */
export function probeCreatedTarget(
  target: ImpactStep,
  window: readonly ImpactStep[],
  hostOrder: HostOrderOf<ImpactStep>,
  readers: ObjectIdReaders,
): boolean {
  if (isAnonymousActor(target.actor) || isUnknownDerivedPrincipal(target.actor)) return false
  const peers = window.filter(s => !sameImpactPrincipal(s, target))
  const minted = (w: ImpactStep, id: string): boolean => {
    // An object a peer provably created or was served first existed before `w`, whatever `w` (a search) returned.
    const peerExistedBefore = peers.some(
      p =>
        hostOrder(p, w) === 'before' &&
        ((mayHaveLanded(p) &&
          writesTargetCollection(p, target, id) &&
          servedIds(p, readers).has(id)) ||
          servedTargetObject(p, target, id, readers)) &&
        !mayBeRemovedBetween(window, p, w, id, hostOrder),
    )
    if (peerExistedBefore) return false
    if (!requestMayNameId(w, id, readers.idsOf)) return true
    // A client-chosen id: only a create-shaped write (never an update of an existing object), unseen by any peer before.
    const method = w.method.toUpperCase()
    const creates =
      method === 'POST'
        ? writesTargetCollection(w, target, id)
        : method === 'PUT' && targetSegments(w).at(-1) === id
    return (
      creates &&
      !peers.some(p => hostOrder(w, p) !== 'before' && stepMayNameId(p, id, readers.idsOf))
    )
  }
  const own = window
    .filter(
      w =>
        w !== target &&
        w.id !== target.id &&
        sameImpactPrincipal(w, target) &&
        mayHaveLanded(w) &&
        hostOrder(target, w) !== 'before',
    )
    .map(w => ({ w, ids: [...servedIds(w, readers)].filter(id => minted(w, id)) }))
  if (own.some(({ w, ids }) => ids.some(id => targetNamesId(target, w, id, readers)))) return true
  const ownIds = new Set(own.flatMap(({ ids }) => ids))
  return selfReadJsonReadings(target).some(json => {
    const root = readers.rootId(json)
    if (root !== null) return ownIds.has(root)
    const ids = [...readers.idsOf(json)]
    return ids.length > 0 && ids.every(id => ownIds.has(id))
  })
}

/** Shortest value, and fewest distinct characters, that read as secret material rather than a flag, a word or a mask. */
const SECRET_VALUE_MIN_CHARS = 8
const SECRET_VALUE_MIN_DISTINCT_CHARS = 5

/** A run of one repeated character no random secret shows: three of a symbol (`***`), or four of anything (`xxxx`). */
const hasMaskRun = (value: string): boolean =>
  [...value].some((c, i, all) => {
    if (c !== all[i + 1] || c !== all[i + 2]) return false
    const symbol = c.toLowerCase() === c.toUpperCase() && !(c >= '0' && c <= '9')
    return symbol || c === all[i + 3]
  })

/**
 * The recorded value is the secret itself: no mask, and no `[` (every host redaction token is bracketed). An unsalted
 * digest is equal for equal content (two projects holding the same file), so a `hash` leaf counts only as a salted
 * crypt / PHC string (`$<id>$...`).
 */
const isVerbatimSecret = (leaf: string, value: string): boolean =>
  value.length >= SECRET_VALUE_MIN_CHARS &&
  new Set(value).size >= SECRET_VALUE_MIN_DISTINCT_CHARS &&
  !hasMaskRun(value) &&
  !value.includes('[') &&
  (!leaf.toLowerCase().endsWith('hash') || value.startsWith('$'))

const digestOf = (fp: StructuredSecretFingerprint): string => fp.sha256Prefix.trim().toLowerCase()

/**
 * recall-38f9679a0c: the probe serves a peer's secret from a source its own principal was refused, whoever created the
 * object that embeds it (one's own export of a project one may not read). True only when, on one source `d`:
 *   1. the probe's principal got a 403 reading `d` strictly before the probe, was never served `d`, and no write that
 *      names `d` (a grant) may have landed in between;
 *   2. a named peer was served substantive data on `d`, which no anonymous caller is; and
 *   3. the probe carries a secret of that peer's read, verbatim or by fingerprint, that the probe's principal never sent
 *      and that neither it, an anonymous caller nor a tenant peer was served anywhere else.
 */
export function embeddedDeniedPeerSecret(
  probe: ImpactStep,
  windowSteps: readonly ImpactStep[],
  allSteps: readonly ImpactStep[],
  hostOrder: HostOrderOf<ImpactStep>,
  readers: EmbeddedSecretReaders,
): boolean {
  const named = (s: ImpactStep): boolean =>
    !isAnonymousActor(s.actor) && !isUnknownDerivedPrincipal(s.actor)
  const served = (s: ImpactStep): boolean => outcomeIsOk(foldStatus(s.status))
  if (!named(probe) || !served(probe) || !stepServesSubstantiveData(probe)) return false
  const own = (s: ImpactStep): boolean => sameImpactPrincipal(s, probe)
  const probeAt = targetSegments(probe)
  const probeValues = new Set(
    selfReadJsonReadings(probe).flatMap(json => [...flattenJson(json).values()]),
  )
  const probeDigests = new Set(
    (probe.structuredSecretMatches ?? []).filter(readers.eligibleFingerprint).map(digestOf),
  )
  /** The own object the probe reads: its creation, its collection listing or another read of it. */
  const ownObject = (s: ImpactStep): boolean =>
    own(s) &&
    (startsWithSegments(targetSegments(s), probeAt) ||
      startsWithSegments(probeAt, targetSegments(s)))

  const mayHaveGainedAccess = (d: ImpactStep): boolean => {
    const at = targetSegments(d)
    const sourceIds = at.filter((_, i) =>
      readers.objectScoped({ pathAndQuery: `/${at.slice(Math.max(0, i - 1), i + 1).join('/')}` }),
    )
    return windowSteps.some(
      w =>
        mayHaveLanded(w) &&
        hostOrder(w, d) !== 'before' &&
        hostOrder(probe, w) !== 'before' &&
        (startsWithSegments(targetSegments(w), at) ||
          sourceIds.some(id => requestMayNameId(w, id, readers.idsOf))) &&
        // The request that created the probed object names its source and grants nothing.
        !(own(w) && [...servedIds(w, readers)].some(id => targetNamesId(probe, w, id, readers))),
    )
  }

  const disclosesSecretOf = (v: ImpactStep, d: ImpactStep): boolean => {
    /** Served off the source to the probe's principal, an anonymous caller or a tenant peer: not `v`'s secret. */
    const elsewhere = allSteps.filter(
      s =>
        s.id !== probe.id &&
        served(s) &&
        !sameImpactPrincipal(s, v) &&
        !sameImpactTarget(s, d) &&
        (own(s) || isAnonymousActor(s.actor) || shareTenantOrBothUntenanted(s.actor, probe.actor)),
    )
    const heldElsewhere = (value: string): boolean =>
      elsewhere.some(
        s =>
          !ownObject(s) &&
          (stepBodyAmbiguous(s) ||
            (s.body ?? '').includes(value) ||
            selfReadJsonReadings(s).some(json => [...flattenJson(json).values()].includes(value))),
      )
    const sentByProbe = (value: string): boolean =>
      allSteps.some(s => own(s) && requestMayNameId(s, value, readers.idsOf))
    const verbatim = selfReadJsonReadings(v).some(json =>
      [...flattenJson(json)].some(([path, value]) => {
        const leaf = path.split('.').pop() ?? ''
        return (
          probeValues.has(value) &&
          readers.secretField(leaf) &&
          isVerbatimSecret(leaf, value) &&
          !heldElsewhere(value) &&
          !sentByProbe(value)
        )
      }),
    )
    if (verbatim) return true
    // A fingerprint does not say which plane carried it, so one on an own write may be the value that write sent.
    const shared = new Set(
      elsewhere
        .filter(s => !ownObject(s) || !isReadMethod(s.method))
        .flatMap(s => [
          ...(s.structuredSecretMatches ?? []).map(digestOf),
          ...(s.secretMatches ?? []).map(raw => raw.trim().toLowerCase()),
        ]),
    )
    const me = probe.actor.handle?.trim().toLowerCase()
    return (v.structuredSecretMatches ?? []).some(
      fp =>
        readers.eligibleFingerprint(fp) &&
        fp.ownerPersona?.trim().toLowerCase() !== me &&
        probeDigests.has(digestOf(fp)) &&
        !shared.has(digestOf(fp)),
    )
  }

  return windowSteps.some(
    d =>
      own(d) &&
      isReadMethod(d.method) &&
      foldStatus(d.status).kind === 'forbidden' &&
      hostOrder(d, probe) === 'before' &&
      evaluateOriginParity(d, probe).ok &&
      !allSteps.some(
        s =>
          own(s) &&
          isReadMethod(s.method) &&
          served(s) &&
          sameSegments(targetSegments(s), targetSegments(d)),
      ) &&
      !mayHaveGainedAccess(d) &&
      allSteps.some(
        v =>
          named(v) &&
          !own(v) &&
          sameImpactTarget(v, d) &&
          evaluateOriginParity(v, d).ok &&
          stepServesSubstantiveData(v) &&
          !anonymousServedSameTarget(allSteps, v) &&
          disclosesSecretOf(v, d),
      ),
  )
}
