/**
 * Facts for a tenancy `victim_object_binding_missing` rejection (`layer: verify`): the kernel found no object id
 * around the canary in the anchor response. Pure selectors over host-recorded exchanges covering every binding source
 * the kernel's `createdObjectBinding` reads (JSON record, created `Location` / PRG redirect, HTML / non-JSON owner
 * readback); facts only, never a binding — the kernel's rejection stands.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { isIdSegment } from '../../kernel/oracles/tenancy-created-id-html-read.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { jsonRootKeys, responseContentType } from './prove-explicit-bindings.ts'
import { createdLocationDocument } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx, pathSegmentsOf, stepOf } from './prove-request-targets.ts'

type RootScalar = { readonly key: string; readonly value: string | number }

/** The string / number scalars of the anchor response root (an object, else `array[0]`), in key order. */
function rootScalarsOf(json: unknown): RootScalar[] {
  const root = Array.isArray(json) ? json[0] : json
  if (!root || typeof root !== 'object' || Array.isArray(root)) return []
  return Object.entries(root as Record<string, unknown>).flatMap(([key, value]) =>
    typeof value === 'string' || typeof value === 'number' ? [{ key, value }] : [],
  )
}

/** Masked shape of a scalar (type + length), never its value: a seed-carrying value is withheld outright. */
function maskedShape(value: string | number, canary: string): string {
  if (typeof value === 'number') return `number(${String(value).length})`
  return value.includes(canary) ? 'string(withheld: carries the canary)' : `string(${value.length})`
}

/** The anchor root's id-keyed scalars (`baselineIdKeyKind`) as `key:shape:kind` and their canary-free values. */
export function anchorRootIdsOf(
  anchor: RecordedProveExchange,
  canary: string,
): { readonly keys: readonly string[]; readonly values: readonly string[] } {
  const ided = rootScalarsOf(anchor.responseJson).flatMap(s => {
    const kind = baselineIdKeyKind(s.key)
    return kind ? [{ s, kind }] : []
  })
  return {
    keys: ided.map(({ s, kind }) => `${s.key}:${maskedShape(s.value, canary)}:${kind}`),
    values: ided.flatMap(({ s }) => {
      const v = String(s.value).trim()
      return v === '' || v.includes(canary) ? [] : [v]
    }),
  }
}

/**
 * `anchorRootIds`: the anchor root's id-keyed scalars (`baselineIdKeyKind`, the same key classifier the
 * baseline-id rule uses) as `key:shape:kind`. `probeSegMatch`: every root scalar (id-keyed or not) whose value
 * equals a probe path segment, with every matching segment index, the preceding collection segment, and whether its
 * key is id-keyed — so a script can see which created-object value the probe actually addressed.
 */
export function anchorRootIdFacts(
  anchor: RecordedProveExchange,
  probe: RecordedProveExchange,
  canary: string,
): string {
  const scalars = rootScalarsOf(anchor.responseJson)
  const ids = anchorRootIdsOf(anchor, canary).keys
  const segs = pathSegmentsOf(probe.path.split('?')[0] ?? '')
  const matches = scalars.flatMap(s => {
    const value = String(s.value).trim()
    if (value === '' || value.includes(canary)) return []
    const at = segs.flatMap((seg, i) =>
      seg === value ? [`seg${i} after ${JSON.stringify(segs[i - 1] ?? '')}`] : [],
    )
    if (at.length === 0) return []
    return [`${s.key}@${at.join(', ')} idKeyed=${baselineIdKeyKind(s.key) !== null}`]
  })
  const template = normalizePathTemplate(probe.path).split(canary).join('<victimCanary>')
  const segMatch =
    matches.length > 0
      ? `[${matches.join('; ')}]`
      : `none (probe ${template} addresses no anchor root scalar)`
  return ` anchorRootIds=[${ids.join(', ')}] probeSegMatch=${segMatch}`
}

/**
 * Non-JSON binding facts of the anchor (empty for a JSON anchor with no created `Location` and no HTML readback):
 * `anchorLocation` — the created-object `Location` of a `201` / PRG `302` / `303` anchor (path template, canary masked)
 * and the probe segment its last path segment matches; `ownerHtmlReadback` — the latest owner (same persona + tenant)
 * 2xx non-JSON read after the anchor and before the probe whose response returns the canary while its own request
 * never carries it, with its Content-Type and path template (`none` when the anchor itself is non-JSON and no such read
 * exists); a read the kernel cannot count (the skipped first post-create slot, or past an owner credential break) carries
 * `ownerReadbackCounted=false` and the concrete next step ({@link uncountedReadbackFact}). Kernel binding paths these
 * name: the created `Location` id and the owner readback of that object.
 */
export function anchorNonJsonBindingFacts(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
  probe: RecordedProveExchange,
  canary: string,
): string {
  const mask = (path: string) => normalizePathTemplate(path).split(canary).join('<victimCanary>')
  const doc = createdLocationDocument(anchor)
  const probeSegs = pathSegmentsOf(probe.path.split('?')[0] ?? '')
  const tail = doc?.location.path.at(-1)
  const tailAt = tail === undefined || tail.includes(canary) ? -1 : probeSegs.indexOf(tail)
  const location = doc
    ? ` anchorLocation=${mask(`/${doc.location.path.join('/')}`)} ` +
      `probeAddressesLocationTail=${tailAt >= 0 ? `seg${tailAt}` : 'none'}` +
      prgStaticTailFact(exchanges, doc.location.path, canary)
    : ''
  const qualifies = (e: RecordedProveExchange): boolean =>
    e.seq > anchor.seq &&
    e.seq < probe.seq &&
    e.roleTag !== 'probe' &&
    e.actorPersona === anchor.actorPersona &&
    e.actorTenant === anchor.actorTenant &&
    isHttp2xx(e.status) &&
    e.responseJson === undefined &&
    e.responseBody.includes(canary) &&
    !e.pathAndQuery.includes(canary) &&
    !(e.requestBody ?? '').includes(canary) &&
    decodedRequestOf(e).isReadOperation
  const showPage = (e: RecordedProveExchange): boolean => qualifies(e) && readbackPathNamesId(e)
  const lineage = ownerLineageAfter(exchanges, anchor)
  const counted = lineage.reads.slice(1).findLast(showPage)
  const readback = counted ?? exchanges.findLast(showPage) ?? exchanges.findLast(qualifies)
  const html = readback
    ? ` ownerHtmlReadback=${stepOf(exchanges, readback)} ` +
      `(content-type ${responseContentType(readback)}) path=${mask(readback.path)}` +
      (counted
        ? ''
        : readbackPathNamesId(readback)
          ? uncountedReadbackFact(exchanges, lineage, readback, mask(readback.path))
          : LISTING_READBACK_FACT)
    : anchor.responseJson === undefined
      ? ` anchorContentType=${responseContentType(anchor)} ownerHtmlReadback=none`
      : ''
  const write = anchor.responseJson === undefined && !decodedRequestOf(probe).isReadOperation
  return `${location}${html}${write ? htmlWriteRecipeFact(mask(probe.path)) : ''}`
}

/**
 * Host mirror of the kernel's HTML owner-readback path rule (`tenancy-created-id-html-read.ts`): the read's own path
 * must carry an id segment other than the actor's tenant — a templated dynamic segment (owner show page) or a
 * digit-bearing token (the kernel's own `isIdSegment`, the created-Location id shape) — so a listing page (`/items`) never binds.
 */
function readbackPathNamesId(e: RecordedProveExchange): boolean {
  const path = e.path.split('?')[0] ?? ''
  // @syntactic-regex: url-delimiter
  if (/[%#]/.test(path)) return false
  const own = pathSegmentsOf(path).filter(Boolean)
  const tpl = normalizePathTemplate(path).split('/').filter(Boolean)
  const tenant = (e.actorTenant ?? '').trim().toLowerCase()
  return (
    tpl.length === own.length &&
    own.some(
      (seg, i) => (tpl[i] === ':id' || isIdSegment(seg)) && seg.trim().toLowerCase() !== tenant,
    )
  )
}

/** Why a canary-returning owner read of a listing page (no id in its path) cannot bind, and the show-page repair. */
const LISTING_READBACK_FACT =
  ' ownerReadbackCounted=false readbackPathNamesNoId=true; next: this owner read is a listing page whose path names ' +
  "no object id, and the kernel binds an HTML owner readback only on the object's own show page: adopt the id from " +
  'this page, then send two owner GETs of /<collection>/<id> (same victimSetup persona and session, the created id ' +
  'in the path, no canary in the request) that return the canary; the kernel skips the first'

/**
 * The J-N2 / J-N1b HTML write recipe for a write probe over a non-JSON (HTML / PRG) victim object that missed the owner
 * readback binding: the kernel's `htmlSeedPathBinding` / `prgHtmlWriteBinding` choreography, step by step (C10V4).
 */
function htmlWriteRecipeFact(path: string): string {
  return (
    ' htmlWriteRecipe=J-N2; next: an HTML write binds the victim object only through owner reads: (1) the ' +
    "role:'victimSetup' create (or a canary-free PRG create, then the same persona's fill of the redirect id " +
    'carrying the canary); (2) an owner GET of the object page that is NOT the first owner response after the ' +
    "canary write (send two), the last as role:'beforeRead', returning the canary without sending it; (3) the " +
    `probe write to that same page path (${path}, optionally plus one static action segment); (4) after the probe, ` +
    "the owner's role:'afterRead' GET of the beforeRead path returning the mutationCanary; keep every owner step on " +
    'one unbroken session'
  )
}

/**
 * Host mirror of the kernel's owner credential lineage after the create (`tenancy-created-id.ts` `lineageAfter`): the
 * owner's (same persona + tenant) exchanges after `anchor` in `seq` order, each carrying a credential fingerprint equal to
 * the previous one or changed right after a `Set-Cookie` on it. `breakAt`: the first exchange that ended the walk (missing
 * fingerprint or an unattested change), `null` when none did. `reads[0]` is the slot the kernel skips (flash replay).
 */
export interface OwnerLineage {
  readonly reads: readonly RecordedProveExchange[]
  readonly breakAt: RecordedProveExchange | null
}

const fingerprintOf = (e: RecordedProveExchange): string =>
  (e.credentialFingerprint ?? '').trim().toLowerCase()
const setsCookie = (e: RecordedProveExchange): boolean =>
  Object.keys(e.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
const ownerKey = (e: RecordedProveExchange): string =>
  `${e.actorPersona.trim().toLowerCase()}\u0000${(e.actorTenant ?? '').trim().toLowerCase()}`

export function ownerLineageAfter(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange,
): OwnerLineage {
  const owner = ownerKey(anchor)
  const after = exchanges
    .filter(e => e.seq > anchor.seq && ownerKey(e) === owner)
    .sort((a, b) => a.seq - b.seq)
  if (!fingerprintOf(anchor)) return { reads: [], breakAt: anchor }
  const reads: RecordedProveExchange[] = []
  let prev = anchor
  for (const cur of after) {
    const fp = fingerprintOf(cur)
    if (!fp || (fp !== fingerprintOf(prev) && !setsCookie(prev))) return { reads, breakAt: cur }
    reads.push(cur)
    prev = cur
  }
  return { reads, breakAt: null }
}

/**
 * Why the kernel cannot count the latest canary-returning owner read (it is not on the counted owner lineage), with the
 * concrete next step: the first post-create owner response is the skipped flash-replay slot (an auto-followed PRG
 * `302` / `303` lands there too), so a second independent owner GET is needed; a read past an owner credential break
 * (missing fingerprint, or a fingerprint change with no prior `Set-Cookie`) is off the lineage.
 */
function uncountedReadbackFact(
  exchanges: readonly RecordedProveExchange[],
  lineage: OwnerLineage,
  readback: RecordedProveExchange,
  path: string,
): string {
  const at = lineage.breakAt
  // A qualifying owner read with no lineage break is on the lineage; uncounted, it can only be the skipped slot.
  if (lineage.reads[0] === readback || at === null)
    return (
      ' ownerReadbackCounted=false skippedFirstPostCreateRead=true; next: the kernel skips the FIRST owner response ' +
      'after the create (the flash-replay slot, including an auto-followed PRG 302 / 303 redirect), so this first ' +
      `post-create owner read cannot bind the id: after it and before the probe, send a second independent owner GET ` +
      `of ${path} (same victimSetup persona and session, no canary in the request) that again returns the canary`
    )
  const cause = fingerprintOf(at)
    ? 'credential fingerprint changed without a prior Set-Cookie'
    : 'no credential fingerprint'
  return (
    ` ownerReadbackCounted=false owner credential lineage broken at ${stepOf(exchanges, at)} (${cause}); ` +
    'next: keep every owner step after the create on the victimSetup session (no re-login or switched ' +
    'credential), then send two owner GETs of the created object (the kernel skips the first)'
  )
}

/**
 * A created `Location` whose LAST segment is a static view segment after an id (`/<collection>/<id>/<view>`): the
 * Location tail is not the object id, so name that exact Location path as the owner's read (role:'beforeRead', 2xx
 * returning the canary) when the round's beforeRead read another path or none. '' otherwise.
 */
function prgStaticTailFact(
  exchanges: readonly RecordedProveExchange[],
  segs: readonly string[],
  canary: string,
): string {
  const shape = normalizePathTemplate(`/${segs.join('/')}`)
    .split('/')
    .filter(Boolean)
  const tail = segs.at(-1)
  if (tail === undefined || shape.at(-1) === ':id' || !shape.slice(0, -1).includes(':id')) return ''
  const path = `/${segs.join('/')}`
  const before = exchanges.find(e => e.roleTag === 'beforeRead')
  const beforePath = before?.path.split('?')[0]
  if (beforePath === path) return ''
  const shown = (p: string) => p.split(canary).join('<victimCanary>')
  const sent = beforePath === undefined ? 'none' : shown(beforePath)
  return (
    ` prgStaticTail=${JSON.stringify(shown(tail))} beforeRead=${sent}; next: the PRG Location ends in a static ` +
    `segment, so its tail is not the object id: send the owner's role:'beforeRead' 2xx read of exactly ` +
    `${shown(path)} (the second read that returns the canary), then probe the id segment before that tail`
  )
}

/**
 * Facts for a `victim_object_binding_missing` rejection: the anchor step, its response root keys, its id-keyed root
 * scalars and which anchor root value the probe path addressed (`anchorRootIdFacts`), whether it echoed the canary,
 * whether a minted seed shadowed recorded `adoptRecordedValue` calls, and the first recorded unauthenticated 2xx on the probe's
 * route template that already returned the canary (the object reads publicly, so no cross-tenant read can settle
 * there). Facts only; the kernel's rejection stands.
 */
export function victimObjectBindingNote(
  exchanges: readonly RecordedProveExchange[],
  anchor: RecordedProveExchange | undefined,
  probe: RecordedProveExchange,
  canary: string,
  shadowedAdopts: number,
): string {
  const anchorFacts = anchor
    ? `anchor ${stepOf(exchanges, anchor)} seen:[${jsonRootKeys(anchor.responseJson).keys.join(', ')}] ` +
      `echoedCanary=${anchor.responseBody.includes(canary)}${anchorRootIdFacts(anchor, probe, canary)}` +
      anchorNonJsonBindingFacts(exchanges, anchor, probe, canary)
    : 'anchor: none recorded'
  const shadow =
    shadowedAdopts > 0
      ? ` adoptShadowedByMint=true (${shadowedAdopts} adopted id binding(s) ignored: an adopted id binds a ` +
        `baseline-id read only without kovo.mint("victimCanary")); fix: ${ADOPT_SHADOWED_FIX}`
      : ' adoptShadowedByMint=false'
  const route = normalizePathTemplate(probe.path)
  const anon = exchanges.find(
    e =>
      e.credentialFingerprint === null &&
      isHttp2xx(e.status) &&
      normalizePathTemplate(e.path) === route &&
      e.responseBody.includes(canary),
  )
  const publicNote = anon
    ? `\nanonymous #${exchanges.indexOf(anon) + 1} returned ${anon.status} with canary (publicly readable ` +
      'without auth — stop retrying cross_tenant_read on this route)'
    : ''
  return `\nvictim_object_binding_facts: ${anchorFacts}${shadow}${publicNote}`
}

/** The two ways out of a minted `victimCanary` shadowing adopted id bindings (either binds the victim id). */
const ADOPT_SHADOWED_FIX =
  'either drop kovo.mint("victimCanary") so the host binds the baseline id the role:\'victimSetup\' response ' +
  "returned and the role:'probe' request targets (firstSight), or keep the mint and make the role:'victimSetup' 2xx " +
  'response return the created object ' +
  'carrying the canary next to its id'
