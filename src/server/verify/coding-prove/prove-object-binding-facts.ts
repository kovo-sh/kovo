/**
 * Facts for a tenancy `victim_object_binding_missing` rejection (`layer: verify`): the kernel found no object id
 * around the canary in the anchor response. Pure selectors over host-recorded exchanges; facts only, never a binding —
 * the kernel's rejection stands.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { jsonRootKeys } from './prove-explicit-bindings.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx, pathSegmentsOf, stepOf } from './prove-request-targets.ts'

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
      `echoedCanary=${anchor.responseBody.includes(canary)}${anchorRootIdFacts(anchor, probe, canary)}`
    : 'anchor: none recorded'
  const shadow =
    shadowedAdopts > 0
      ? ` adoptShadowedByMint=true (${shadowedAdopts} kovo.adopt call(s) ignored: kovo.adopt binds a baseline-id ` +
        'read only without kovo.mint("victimCanary"))'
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
