/**
 * Secret-free structural wire diffs of a rejected `--prove` round (`layer: verify`), rendered into the
 * `ProveDiagnosticV2` `wireDiff` slot of the rejection hint:
 *   - `controlVsProbe`: allowlisted request METADATA of the probe vs the latest earlier exchange on the same
 *     method + script path: auth carrier (`bearer+cookie (mixed)` vs `cookie`), request `Origin` vs the target
 *     (`same` / `cross` / `none`), header NAMES the probe dropped, status, response media type (an HTML / markup
 *     answer is where JSON leaf diffs go blind), request JSON keys added / removed;
 *   - `probeSeed`: the earlier-sent mint handles the probe's scrubbed response serves although its own request never
 *     sent them, with the probe status and media type (a non-ok probe still serving the owner seed is visible here);
 *   - `stateDelta`: JSON leaf PATHS that changed between the `beforeRead` and `afterRead` readbacks plus
 *     `canaryMatch` (`exact` / `substring_only` / `absent`) of the handles the probe sent in the scrubbed
 *     `afterRead` leaves (a wrapped `mc + '@x.test'` reads `substring_only`); a non-JSON `afterRead` is matched on its
 *     scrubbed body text (`markup_text at body (<media>)`) instead of reading as a silent `absent`;
 *   - `roundDiff`: the first step whose status or response leaf-path set diverged between Round 1 and Round 2,
 *     plus Round 2 request scalars that only a Round 1 response returned (cross-round state reuse);
 *   - `visibilityLeafOf`: the first anchor JSON / XML key/value the kernel's own publicness predicates flag (projected
 *     for `victim_anchor_public_or_shared`; the classification is the kernel's, never a local word list);
 *   - `wrongOraclePivotOf`: the one pivot line of a mismatched-oracle rejection (publicness veto, 1-tenant topology).
 *
 * Values never leave raw: everything rendered passes the round's exact-value mint scrub
 * (`scrubMintedSecretsFromBody`, plaintext -> handle) and then credential-shape `redact()`; the joined diff crosses the
 * one `SanitizedDiagText` boundary (`unsat-diagnostic-ir.ts`: registered console line ceiling, clips counted).
 */
import { decodeXmlWireBody } from '../../core/http/xml-wire-codec.ts'
import {
  objectHasPublicShareIntent,
  objectHasShareKey,
} from '../../kernel/oracles/tenancy-visibility.ts'
import { redact } from '../../redact.ts'
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveSettlementKind } from './oracle-spec-compile.ts'
import { describeOracles } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { DiagTextSanitizer } from './unsat-diagnostic-ir.ts'

/**
 * Where the probe-sent mint handles appear in the scrubbed `afterRead`: its JSON leaves (`exact` / `substring_only`),
 * the body text of a non-JSON (HTML / markup) readback (`markup_text`), or nowhere (`absent`).
 */
export type CanaryMatch = 'exact' | 'substring_only' | 'markup_text' | 'absent'

export interface ProveStateDelta {
  /** Rendered `stateDelta` section (leaf paths only, scrubbed). */
  readonly text: string
  readonly canaryMatch: CanaryMatch
  /** Leaf path carrying the handle inside a larger value (`substring_only`), the markup body (`markup_text`), else `null`. */
  readonly substringPath: string | null
}

/** Structural wire diff sections of the rejecting round (`null` = the round has no such pair). */
export interface ProveWireDiff {
  readonly controlVsProbe: string | null
  readonly probeSeed: string | null
  readonly stateDelta: ProveStateDelta | null
  readonly roundDiff: string | null
}

/** One round's exchanges with that round's exact-value mint scrub. */
export interface WireDiffRound {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly scrub: (text: string) => string
}

export interface WireDiffInput {
  readonly rejecting: WireDiffRound
  /** Round 1 when Round 2 rejected (enables `roundDiff`), else `null`. */
  readonly settledRound1: WireDiffRound | null
  /** Role tags (canonical + registry synonyms) that play the before / after readbacks and the probe. */
  readonly beforeTags: readonly string[]
  readonly afterTags: readonly string[]
  readonly probeTags: readonly string[]
}

const wireOf =
  (...scrubs: readonly ((text: string) => string)[]) =>
  (text: string): string =>
    redact(scrubs.reduce((out, scrub) => scrub(out), text))

const headerNamesOf = (h: Readonly<Record<string, string>>): string[] =>
  Object.keys(h).map(k => k.toLowerCase())

/** The header `name` (case-insensitive), `undefined` when absent. */
export function headerOf(h: Readonly<Record<string, string>>, name: string): string | undefined {
  const key = Object.keys(h).find(k => k.toLowerCase() === name)
  return key === undefined ? undefined : h[key]
}

/** The script-authored URL and the resolved pathname of one hop, recorded or about to be sent. */
type WireRouteSource = Pick<RecordedProveExchange, 'rawRequestUrl' | 'origin' | 'path'>

/** Script-authored pathname (mint HANDLES, never plaintexts); the resolved path when unparseable. */
export function scriptPathOf(ex: WireRouteSource): string {
  try {
    return new URL(ex.rawRequestUrl, ex.origin).pathname
  } catch {
    return ex.path
  }
}

/**
 * The pathname the host actually SENT, as a route shape safe to surface: every segment the host's egress substitution
 * rewrote (a mint handle or a vault secret in the script URL) folds to `:id`, so neither a handle (a per-round phantom
 * route) nor its plaintext ever leaves; `null` when the substitution changed the segment count (no sound alignment).
 */
export function wireRouteOf(ex: WireRouteSource): string | null {
  const script = scriptPathOf(ex)
  if (script === ex.path) return ex.path
  const sent = ex.path.split('/')
  const authored = script.split('/')
  if (sent.length !== authored.length) return null
  return sent.map((seg, i) => (seg === authored[i] ? seg : ':id')).join('/')
}

/**
 * Credential carriers of a request: the `Authorization` scheme token (only when a credential follows it, so a
 * bare token is never echoed) and the presence of a `Cookie` header. Values are never read beyond the scheme.
 */
function authCarrierOf(ex: RecordedProveExchange): string {
  const carriers: string[] = []
  const auth = headerOf(ex.requestHeaders, 'authorization')
  if (auth !== undefined) {
    const scheme = /^([A-Za-z][A-Za-z0-9_-]*)\s+\S/.exec(auth.trim())?.[1]
    carriers.push(scheme ? scheme.toLowerCase() : 'authorization')
  }
  if (headerOf(ex.requestHeaders, 'cookie') !== undefined) carriers.push('cookie')
  if (carriers.length === 0) return 'none'
  return carriers.length > 1 ? `${carriers.join('+')} (mixed)` : carriers[0]!
}

/** Request `Origin` relative to the target origin: `same`, `cross`, or `none` (no Origin header). */
function originRelationOf(ex: RecordedProveExchange): string {
  const origin = headerOf(ex.requestHeaders, 'origin')?.trim()
  if (!origin) return 'none'
  return origin === ex.origin ? 'same' : 'cross'
}

const objectKeysOf = (v: unknown): string[] =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v) : []

const arrow = (a: string, b: string): string => (a === b ? a : `${a} -> ${b}`)

/** The response media type essence (`text/html`, `application/json`; `none` when the header is absent). */
function mediaOf(ex: RecordedProveExchange): string {
  const essence = headerOf(ex.responseHeaders, 'content-type')?.split(';')[0]?.trim().toLowerCase()
  return essence ? essence : 'none'
}

/**
 * The probe's structural twin: the latest earlier exchange on the same method + script path, preferring the
 * probe's own persona (the carrier / origin / header diff is then the only moving part).
 */
function controlTwinOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): RecordedProveExchange | undefined {
  const path = scriptPathOf(probe)
  const twins = exchanges
    .slice(0, exchanges.indexOf(probe))
    .filter(e => e.method === probe.method && scriptPathOf(e) === path)
  return twins.findLast(e => e.actorPersona === probe.actorPersona) ?? twins.at(-1)
}

function controlVsProbeOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange | undefined,
): string | null {
  if (!probe) return null
  const control = controlTwinOf(exchanges, probe)
  if (!control) return null
  const step = (e: RecordedProveExchange): number => exchanges.indexOf(e) + 1
  const probeHeaders = new Set(headerNamesOf(probe.requestHeaders))
  const dropped = headerNamesOf(control.requestHeaders).filter(h => !probeHeaders.has(h))
  const [cKeys, pKeys] = [objectKeysOf(control.requestJson), objectKeysOf(probe.requestJson)]
  const keyDelta = [
    ...pKeys.filter(k => !cKeys.includes(k)).map(k => `+${k}`),
    ...cKeys.filter(k => !pKeys.includes(k)).map(k => `-${k}`),
  ]
  return [
    `controlVsProbe #${step(control)}->#${step(probe)}:`,
    `persona ${arrow(control.actorPersona, probe.actorPersona)},`,
    `authCarrier ${arrow(authCarrierOf(control), authCarrierOf(probe))},`,
    `origin ${arrow(originRelationOf(control), originRelationOf(probe))},`,
    `headersDropped [${dropped.join(',')}],`,
    `status ${arrow(String(control.status), String(probe.status))},`,
    `media ${arrow(mediaOf(control), mediaOf(probe))},`,
    `bodyKeysChanged [${keyDelta.join(',')}]`,
  ].join(' ')
}

/**
 * The mint handles sent by earlier exchanges that the probe's scrubbed response serves although the probe's own
 * request never sent them (`null` when none): a denied or HTML probe still serving the owner seed stays visible.
 */
function probeSeedOf(
  round: WireDiffRound,
  probe: RecordedProveExchange | undefined,
): string | null {
  if (!probe) return null
  const earlier = round.exchanges.slice(0, round.exchanges.indexOf(probe))
  const seeds = [...new Set(earlier.flatMap(e => e.usedHandles))].filter(
    h => !probe.usedHandles.includes(h),
  )
  const body = round.scrub(probe.responseBody)
  const served = seeds.filter(h => body.includes(h))
  if (served.length === 0) return null
  const step = round.exchanges.indexOf(probe) + 1
  return `probeSeed #${step}: HTTP ${probe.status} ${mediaOf(probe)} serves [${served.join(',')}]`
}

/** Scalar JSON leaves (`path -> value`) in breadth-first order, bounded by the shared JSON walk ceiling. */
function scalarLeavesOf(root: unknown): Map<string, string | number | boolean | null> {
  const out = new Map<string, string | number | boolean | null>()
  if (root === null || typeof root !== 'object') return out
  const paths = new WeakMap<object, string>([[root, '']])
  walkJsonBfs(root, node => {
    const base = paths.get(node) ?? ''
    for (const [key, value] of Object.entries(node)) {
      const path = base ? `${base}.${key}` : key
      if (value !== null && typeof value === 'object') {
        if (!paths.has(value)) paths.set(value, path)
      } else if (
        value === null ||
        typeof value === 'string' ||
        typeof value === 'number' ||
        typeof value === 'boolean'
      ) {
        out.set(path, value)
      }
    }
  })
  return out
}

const taggedWith = (
  exchanges: readonly RecordedProveExchange[],
  tags: readonly string[],
): RecordedProveExchange[] =>
  exchanges.filter(e => e.roleTag !== undefined && tags.includes(e.roleTag))

function canaryMatchOf(
  after: ReadonlyMap<string, unknown>,
  handles: readonly string[],
  scrub: (text: string) => string,
): { readonly match: CanaryMatch; readonly path: string | null } {
  let substringPath: string | null = null
  for (const [path, value] of after) {
    if (typeof value !== 'string') continue
    const scrubbed = scrub(value)
    for (const h of handles) {
      if (scrubbed === h) return { match: 'exact', path: null }
      if (substringPath === null && scrubbed.includes(h)) substringPath = path
    }
  }
  return substringPath === null
    ? { match: 'absent', path: null }
    : { match: 'substring_only', path: substringPath }
}

/** A non-JSON readback's canary match on its scrubbed body text (a markup leaf has no JSON path). */
function bodyCanaryMatchOf(
  after: RecordedProveExchange,
  handles: readonly string[],
  scrub: (text: string) => string,
): { readonly match: CanaryMatch; readonly path: string | null } {
  const body = scrub(after.responseBody)
  return handles.some(h => body.includes(h))
    ? { match: 'markup_text', path: `body (${mediaOf(after)})` }
    : { match: 'absent', path: null }
}

function stateDeltaOf(
  round: WireDiffRound,
  probe: RecordedProveExchange | undefined,
  input: WireDiffInput,
): ProveStateDelta | null {
  const before = taggedWith(round.exchanges, input.beforeTags)[0]
  const after = taggedWith(round.exchanges, input.afterTags).at(-1)
  if (!before || !after) return null
  const [b, a] = [scalarLeavesOf(before.responseJson), scalarLeavesOf(after.responseJson)]
  const changed = [...new Set([...b.keys(), ...a.keys()])].filter(
    p => !b.has(p) || !a.has(p) || b.get(p) !== a.get(p),
  )
  const sent = probe?.usedHandles.length
    ? probe.usedHandles
    : [...new Set(round.exchanges.flatMap(e => e.usedHandles))]
  const canary =
    after.responseJson !== undefined && after.responseJson !== null
      ? canaryMatchOf(a, sent, round.scrub)
      : bodyCanaryMatchOf(after, sent, round.scrub)
  const at = canary.path === null ? '' : ` at ${canary.path}`
  return {
    text:
      `stateDelta beforeRead#${round.exchanges.indexOf(before) + 1}->afterRead` +
      `#${round.exchanges.indexOf(after) + 1}: changed [${changed.join(',')}], ` +
      `canaryMatch ${canary.match}${at}`,
    canaryMatch: canary.match,
    substringPath: canary.path,
  }
}

/** Request scalars of one exchange: raw path segments, query values, request JSON scalar leaves. */
function requestScalarsOf(ex: RecordedProveExchange): string[] {
  const json = [...scalarLeavesOf(ex.requestJson).values()].map(v => String(v))
  return [...scriptPathOf(ex).split('/'), ...Object.values(ex.query), ...json].filter(s => s !== '')
}

const responseValuesOf = (ex: RecordedProveExchange): Set<string> =>
  new Set([...scalarLeavesOf(ex.responseJson).values()].map(v => String(v)))

function roundDiffTextOf(r1: WireDiffRound, r2: WireDiffRound): string | null {
  const [x1, x2] = [r1.exchanges, r2.exchanges]
  const parts: string[] = []
  for (let i = 0; i < Math.max(x1.length, x2.length); i += 1) {
    const [a, b] = [x1[i], x2[i]]
    if (!a || !b) {
      parts.push(`roundDiff step ${i + 1}: ${a ? 'missing in R2' : 'extra in R2'}`)
      break
    }
    const [la, lb] = [
      [...scalarLeavesOf(a.responseJson).keys()],
      [...scalarLeavesOf(b.responseJson).keys()],
    ]
    const leafDelta = [
      ...lb.filter(p => !la.includes(p)).map(p => `+${p}`),
      ...la.filter(p => !lb.includes(p)).map(p => `-${p}`),
    ]
    if (a.status === b.status && leafDelta.length === 0) continue
    parts.push(
      `roundDiff step ${i + 1} ${b.method} ${scriptPathOf(b)}: status ${arrow(String(a.status), String(b.status))}, ` +
        `leaves [${leafDelta.join(',')}]`,
    )
    break
  }
  const r1Returned = new Set(x1.flatMap(e => [...responseValuesOf(e)]))
  const reused: string[] = []
  x2.forEach((ex, i) => {
    const seenInR2 = new Set(x2.slice(0, i).flatMap(e => [...responseValuesOf(e)]))
    for (const s of requestScalarsOf(ex)) {
      if (r1Returned.has(s) && !seenInR2.has(s)) reused.push(`#${i + 1}=${JSON.stringify(s)}`)
    }
  })
  if (reused.length > 0)
    parts.push(`reused R1 response scalars [${[...new Set(reused)].join(', ')}]`)
  return parts.length === 0 ? null : parts.join('; ')
}

/** Structural wire diff sections of the rejecting round (unrendered; values not yet scrubbed). */
export function proveWireDiffOf(input: WireDiffInput): ProveWireDiff {
  const { rejecting } = input
  const probe = taggedWith(rejecting.exchanges, input.probeTags)[0] ?? rejecting.exchanges.at(-1)
  return {
    controlVsProbe: controlVsProbeOf(rejecting.exchanges, probe),
    probeSeed: probeSeedOf(rejecting, probe),
    stateDelta: stateDeltaOf(rejecting, probe, input),
    roundDiff: input.settledRound1 ? roundDiffTextOf(input.settledRound1, rejecting) : null,
  }
}

/**
 * The rendered wire diff (`''` when no section applies): the sections joined and passed through the rejection's
 * `SanitizedDiagText` boundary (both rounds' exact-value mint scrubs, token mask, `redact()`, registered line clip).
 */
export function renderProveWireDiff(diff: ProveWireDiff, sanitizer: DiagTextSanitizer): string {
  const sections = [
    diff.controlVsProbe,
    diff.probeSeed,
    diff.stateDelta?.text ?? null,
    diff.roundDiff,
  ].flatMap(s => (s === null ? [] : [s]))
  return sections.length === 0 ? '' : sanitizer.text(sections.join(' | '))
}

/** One anchor key/value the kernel's publicness predicates flag. */
export interface VisibilityLeaf {
  readonly step: number
  readonly roleTag: string
  readonly side: 'request' | 'response'
  readonly path: string
  /** `key=value` rendered through the round's mint scrub + `redact()`. */
  readonly rendered: string
}

/** First scalar entry of `root` whose single-entry projection the kernel publicness predicates flag. */
function flaggedEntryOf(root: unknown): { path: string; key: string; value: unknown } | null {
  let hit: { path: string; key: string; value: unknown } | null = null
  if (root === null || typeof root !== 'object') return null
  const paths = new WeakMap<object, string>([[root, '']])
  walkJsonBfs(root, node => {
    const base = paths.get(node) ?? ''
    for (const [key, value] of Object.entries(node)) {
      const path = base ? `${base}.${key}` : key
      if (value !== null && typeof value === 'object') {
        if (!paths.has(value)) paths.set(value, path)
        continue
      }
      const single = { [key]: value }
      if (objectHasShareKey(single) || objectHasPublicShareIntent(single)) {
        hit = { path, key, value }
        return true
      }
    }
    return false
  })
  return hit
}

/**
 * One side's structured body: the recorded JSON, else an XML-typed body projected by the shared wire codec (element
 * text leaves; a non-XML media type, HTML / XHTML or a malformed document yields `null`).
 */
function structuredSideOf(ex: RecordedProveExchange, side: 'request' | 'response'): unknown {
  const [json, headers, body] =
    side === 'response'
      ? [ex.responseJson, ex.responseHeaders, ex.responseBody]
      : [ex.requestJson, ex.requestHeaders, ex.requestBody]
  return json !== undefined && json !== null ? json : decodeXmlWireBody(headers, body)
}

/**
 * The first anchor visibility key/value behind a publicness veto: the `anchorTags` exchanges first (response,
 * then request body: JSON, else XML element text), then every other exchange in round order. Classification is
 * the kernel's own predicates.
 */
export function visibilityLeafOf(
  round: WireDiffRound,
  anchorTags: readonly string[],
): VisibilityLeaf | null {
  const anchors = taggedWith(round.exchanges, anchorTags)
  const ordered = [...anchors, ...round.exchanges.filter(e => !anchors.includes(e))]
  const wire = wireOf(round.scrub)
  for (const ex of ordered) {
    for (const side of ['response', 'request'] as const) {
      const hit = flaggedEntryOf(structuredSideOf(ex, side))
      if (!hit) continue
      return {
        step: round.exchanges.indexOf(ex) + 1,
        roleTag: ex.roleTag ?? 'untagged',
        side,
        path: wire(hit.path),
        rendered: wire(`${JSON.stringify(hit.key)}: ${JSON.stringify(hit.value)}`),
      }
    }
  }
  return null
}

/** Settlements that need neither a second tenant nor a tenant-private owner anchor. */
const TENANT_FREE_PIVOT_SETTLEMENTS = [
  'intra_tenant_rbac',
  'missing_authentication',
] as const satisfies readonly ProveSettlementKind[]

/**
 * The RBAC route's wire-only C59 pivot: an asymmetric resource-scoped order on the round's own wire settles with no
 * declared role premise and no second tenant (`resource_scoped_rbac`, an `intra_tenant_rbac` route alias).
 */
const WIRE_ONLY_RBAC_PIVOT = 'resource_scoped_rbac'

/** Canonical oracles of `TENANT_FREE_PIVOT_SETTLEMENTS` + the wire-only RBAC pivot (a missing route fails at load). */
const TENANT_FREE_PIVOT_ORACLES: readonly string[] = TENANT_FREE_PIVOT_SETTLEMENTS.flatMap(s => {
  const route = describeOracles().find(r => r.settlement === s)
  if (route === undefined) throw new Error(`prove-wire-diff: no route settles ${s}`)
  if (s !== 'intra_tenant_rbac') return [route.canonical]
  if (!route.aliases.includes(WIRE_ONLY_RBAC_PIVOT))
    throw new Error(`prove-wire-diff: ${WIRE_ONLY_RBAC_PIVOT} is not an ${s} route alias`)
  return [route.canonical, WIRE_ONLY_RBAC_PIVOT]
})

/** The `wrong_oracle_pivot` guidance line: why the oracle cannot settle here, and the oracles that can. */
export const wrongOraclePivotOf = (why: string): string =>
  `wrong_oracle_pivot: ${why}; pivot to kovo-run --prove ${TENANT_FREE_PIVOT_ORACLES.join(' | ')} ` +
  'or a non-AuthZ oracle'

/** The `wrong_oracle_pivot` verdict line of a kernel publicness veto (`victim_anchor_public_or_shared`). */
export const PUBLIC_ANCHOR_PIVOT = wrongOraclePivotOf(
  'the kernel reads the victim anchor as public / shared, so no cross-tenant oracle settles it',
)
