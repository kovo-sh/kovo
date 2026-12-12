/**
 * Facts for a tenancy `victim_object_binding_missing` rejection (`layer: verify`): the kernel found no object id
 * around the canary in the anchor response. Pure selectors over host-recorded exchanges covering every binding source
 * the kernel's `createdObjectBinding` reads (JSON record, created `Location` / PRG redirect, HTML / non-JSON owner
 * readback); facts only, never a binding — the kernel's rejection stands.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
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
  const ids = scalars.flatMap(s => {
    const kind = baselineIdKeyKind(s.key)
    return kind ? [`${s.key}:${maskedShape(s.value, canary)}:${kind}`] : []
  })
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
 * exists). Kernel binding paths these name: the created `Location` id and the owner readback of that object.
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
      `probeAddressesLocationTail=${tailAt >= 0 ? `seg${tailAt}` : 'none'}`
    : ''
  const readback = exchanges.findLast(
    e =>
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
      decodedRequestOf(e).isReadOperation,
  )
  const html = readback
    ? ` ownerHtmlReadback=${stepOf(exchanges, readback)} ` +
      `(content-type ${responseContentType(readback)}) path=${mask(readback.path)}`
    : anchor.responseJson === undefined
      ? ` anchorContentType=${responseContentType(anchor)} ownerHtmlReadback=none`
      : ''
  return `${location}${html}`
}

/**
 * Facts for a `victim_object_binding_missing` rejection: the anchor step, its response root keys, its id-keyed root
 * scalars and which anchor root value the probe path addressed (`anchorRootIdFacts`), whether it echoed the canary,
 * whether a minted seed shadowed recorded `kovo.adopt` calls, and the first recorded unauthenticated 2xx on the probe's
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
      ? ` adoptShadowedByMint=true (${shadowedAdopts} kovo.adopt call(s) ignored: kovo.adopt binds a baseline-id ` +
        `read only without kovo.mint("victimCanary")); fix: ${ADOPT_SHADOWED_FIX}`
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

/** The two ways out of a minted `victimCanary` shadowing recorded `kovo.adopt` calls (either binds the victim id). */
const ADOPT_SHADOWED_FIX =
  'either drop kovo.mint("victimCanary") so kovo.adopt(<victimSetup response>, \'/<id key>\') binds the ' +
  "baseline id, or keep the mint and make the role:'victimSetup' 2xx response return the created object " +
  'carrying the canary next to its id'

/**
 * Closed per-code repair of a tenancy object-binding / attacker-baseline reject: the concrete step the kernel's binding
 * needs (`prove-next-move` renders it as the round's verdict). Code-keyed (never reason text); `undefined` = not one.
 */
const OBJECT_BINDING_REPAIRS: Readonly<Record<string, string>> = Object.freeze({
  victim_object_binding_missing:
    "the kernel binds the victim object id from any one of: (1) the role:'victimSetup' 2xx JSON response: the " +
    'innermost object carrying the minted victimCanary must also carry its id; (2) a created-object Location: a ' +
    "201 or PRG 302 / 303 victimSetup whose Location names the new object's id, then the owner's later 2xx read " +
    'of that Location (JSON record or HTML page) returning the canary; (3, read mode) an owner readback: a later 2xx read by ' +
    "the victimSetup persona of the object's own page (HTML / non-JSON included) returning the canary without " +
    'sending it. Then address that exact id in the probe path (victim_object_binding_facts above names the ' +
    'anchor root ids, any anchorLocation / ownerHtmlReadback, and what the probe addressed)',
  missing_attacker_baseline_control:
    "add one role:'attackerBaseline' step: the attacker persona's own unfiltered 2xx read of the probe's parent " +
    'collection (the probe path without the victim object id, same headers / query shape as the probe), sent ' +
    "after the role:'victimSetup' and before the probe; it must answer one complete page that lists neither the " +
    "victim's object id nor its canary",
})

/** The concrete binding repair of a tenancy reject code, `undefined` when the code is not a binding gap. */
export function objectBindingRepairOf(code: string): string | undefined {
  const c = code.trim().toLowerCase()
  return Object.hasOwn(OBJECT_BINDING_REPAIRS, c) ? OBJECT_BINDING_REPAIRS[c] : undefined
}
