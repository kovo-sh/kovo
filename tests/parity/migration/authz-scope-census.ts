#!/usr/bin/env node
/**
 * F6 scope-witness census over the AuthZ parity pins (`$0`, offline, no kernel call): which privacy-scope witness each
 * recorded `tests/parity/corpus/*.json` transcript carries, in the terms of the planned `ScopeProofMode` ADT.
 *
 *   same_operation_refusal          the prober was refused on the probe's own operation before AND after the served
 *                                   probe, was served its own object, an anonymous send was refused, and the served
 *                                   request differs from the refused one in framing only
 *   symmetric_collection_partition  the prober was never refused on the probed resource, and both principals listed one
 *                                   collection above it: the owner's listing holds a value the probe addresses, the
 *                                   prober's does not
 *   effect_policy_open              a credentialed probe was served and neither witness is recorded
 *   outside_scope_proof             no credentialed probe was served, so no scope proof applies
 *
 * It reads what a case RECORDED, never what the app would have answered: a pin written for today's kernel holds only the
 * exchanges that kernel needs, so `effect_policy_open` on a TP means "no scope witness on the wire", not "public object".
 *
 * Artifacts (generated, never hand-edited): `authz-scope-census.json` (the split) and `authz-scope-census.jsonl` (one row
 * per pin, with a digest of its case file, so a later corpus change never invalidates the recorded rows of other cases).
 *
 *   node tests/parity/migration/authz-scope-census.ts [--out <dir>]
 */
import { createHash } from 'node:crypto'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import {
  dataBesideError,
  decodeProtocolRequest,
  decodeProtocolResponse,
  PROTOCOL_FRAMING_HEADERS,
  type DecodedRequest,
} from '../../../src/server/protocol/operation-ir.ts'

const CORPUS_DIR = join(import.meta.dirname, '..', 'corpus')
export const CENSUS_DIR = import.meta.dirname
export const SUMMARY_FILE = 'authz-scope-census.json'
export const ROWS_FILE = 'authz-scope-census.jsonl'

export type Population = 'tenancy_pin' | 'intra_rbac_pin' | 'field_scope' | 'receipt' | 'composite'
export type ScopeClass =
  | { readonly mode: 'same_operation_refusal'; readonly reason: 'framing_only_refusal_bracket' }
  | { readonly mode: 'symmetric_collection_partition'; readonly reason: 'both_listings_recorded' }
  | {
      readonly mode: 'effect_policy_open'
      readonly reason:
        | 'never_refused'
        | 'prober_listing_only'
        | 'semantic_delta_requires_policy'
        | 'incomplete_refusal_bracket'
        | 'missing_canonical_wire_403'
    }
  | {
      readonly mode: 'outside_scope_proof'
      readonly reason: 'no_probe' | 'anonymous_probe' | 'probe_not_served'
    }

interface Exchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly body?: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Readonly<Record<string, string>>
}
interface PinView {
  readonly probe?: string
  readonly seq?: Readonly<Record<string, number>>
  readonly priorRunGrants?: readonly string[]
  readonly credentialFree?: readonly string[]
  readonly anchor?: string
  readonly rawRequestBodies?: Readonly<Record<string, string>>
}
export interface CorpusCase {
  readonly id: string
  readonly side: 'tp' | 'fp' | 'retest'
  readonly exchanges?: readonly Exchange[]
  readonly tenancyPin?: PinView
  readonly intraRbacPin?: PinView
  readonly fieldScopeMembership?: unknown
  readonly proofReceipt?: { readonly vulnClass?: string }
  readonly composite?: {
    readonly terminalVulnClass?: string
    readonly oracleFamily?: string
    readonly v8OracleInput?: { readonly family?: string }
  }
}

export interface CensusRow {
  readonly id: string
  readonly population: Population
  readonly side: 'tp' | 'fp'
  readonly mode: ScopeClass['mode']
  readonly reason: ScopeClass['reason']
  /** The owner create that anchors the pin answered without the planted canary (`null`: not anchored on a create). */
  readonly nonEchoingCreate: boolean | null
  readonly caseSha: string
}

/** Exact claim classes of object, function and tenant authorization (receipt and composite pins carry no oracle pin). */
const AUTHZ_CLAIM_CLASSES: ReadonlySet<string> = new Set([
  'abac',
  'access_control',
  'authorization',
  'bfla',
  'bola',
  'bola_write',
  'Broken Access Control',
  'broken_access_control',
  'cross_tenant_export',
  'cross_tenant_read',
  'dual_tenant_abac',
  'idor',
  'privilege_escalation',
])

export function populationOf(c: CorpusCase): Population | null {
  if (c.tenancyPin !== undefined) return 'tenancy_pin'
  if (c.intraRbacPin !== undefined) return 'intra_rbac_pin'
  // The legacy field-scope cases carry no inline pin block: `kernel-parity-pin.test.ts` routes them by this id prefix.
  if (c.fieldScopeMembership !== undefined || c.id.startsWith('v11-k2a-field-scope-'))
    return 'field_scope'
  const chain = c.composite
  const terminal = chain?.v8OracleInput?.family ?? chain?.oracleFamily ?? chain?.terminalVulnClass
  if (terminal !== undefined && AUTHZ_CLAIM_CLASSES.has(terminal)) return 'composite'
  const claim = c.proofReceipt?.vulnClass
  return claim !== undefined && AUTHZ_CLAIM_CLASSES.has(claim) ? 'receipt' : null
}

/** One in-round exchange with its decoded operation, outcome and host order. */
interface Hop {
  readonly ex: Exchange
  readonly order: number
  readonly actor: string | null
  readonly body: unknown
  readonly path: string
  readonly query: string
  readonly op: DecodedRequest
  readonly answer: 'served' | 'refused' | 'other'
}

const parseJson = (text: string | undefined): unknown => {
  if (text === undefined) return undefined
  try {
    return JSON.parse(text) as unknown
  } catch {
    return undefined
  }
}
const canonical = (v: unknown): string => {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`
  if (v === null || typeof v !== 'object') return JSON.stringify(v) ?? 'null'
  const rec = v as Readonly<Record<string, unknown>>
  return `{${Object.keys(rec)
    .sort()
    .map(k => `${JSON.stringify(k)}:${canonical(rec[k])}`)
    .join(',')}}`
}
/** The path a server routes: RFC 3986 dot segments removed, escapes decoded once, empty and trailing segments dropped. */
function routedPath(raw: string): string {
  const url = URL.parse(raw.split('?')[0] ?? '/', 'http://census.invalid')
  const segments = (url?.pathname ?? raw).split('/').filter(s => s !== '')
  return `/${segments
    .map(s => {
      try {
        return decodeURIComponent(s)
      } catch {
        return s
      }
    })
    .join('/')}`
}
const queryPairs = (raw: string): [string, string][] => {
  const at = raw.indexOf('?')
  return at < 0 ? [] : [...new URLSearchParams(raw.slice(at + 1))]
}

const recordBesideError = (ex: Exchange): boolean =>
  scalarsOf(dataBesideError(parseJson(ex.body)), new Set()).size > 0
/**
 * How the app answered one send. Data beside an error (a GraphQL partial answer, a record with an `error` member) is
 * served, never a refusal; a `3xx` is served only for a write (post/redirect/get), never for a read (a login bounce).
 */
function answerOf(op: DecodedRequest, ex: Exchange): Hop['answer'] {
  const got = decodeProtocolResponse(op, {
    status: ex.status,
    headers: ex.responseHeaders ?? {},
    ...(ex.body === undefined ? {} : { body: ex.body }),
  })
  const landed = ex.status >= 200 && ex.status < (ex.method === 'GET' ? 300 : 400)
  if (
    landed &&
    (got.outcome === 'ok' || (got.dataState ?? 'none') !== 'none' || recordBesideError(ex))
  )
    return 'served'
  return got.outcome === 'denied' || got.outcome === 'not_found' ? 'refused' : 'other'
}

function hopsOf(c: CorpusCase): readonly Hop[] {
  const pin = c.tenancyPin ?? c.intraRbacPin ?? {}
  const outside = new Set(pin.priorRunGrants ?? [])
  return (c.exchanges ?? []).flatMap((ex, i): Hop[] => {
    if (outside.has(ex.id)) return []
    const body = pin.rawRequestBodies?.[ex.id] ?? ex.requestJson
    const op = decodeProtocolRequest({
      method: ex.method,
      path: ex.pathAndQuery,
      headers: ex.requestHeaders ?? {},
      ...(body === undefined ? {} : { body }),
    })
    return [
      {
        ex,
        order: pin.seq?.[ex.id] ?? i + 1,
        actor: pin.credentialFree?.includes(ex.id) ? null : (ex.persona ?? null),
        body,
        path: routedPath(ex.pathAndQuery),
        query: canonical(queryPairs(ex.pathAndQuery).sort()),
        op,
        answer: answerOf(op, ex),
      },
    ]
  })
}

const isRefused = (h: Hop): boolean => h.answer === 'refused'
const isServed = (h: Hop): boolean => h.answer === 'served'

/** Headers that only frame a request (`FramingDeltaKind`); any other header is an argument the server may act on. */
const FRAMING_HEADERS: ReadonlySet<string> = new Set([
  ...PROTOCOL_FRAMING_HEADERS,
  'content-type',
  'x-http-method-override',
])
const argumentHeaders = (h: Hop): string =>
  canonical(
    Object.entries(h.ex.requestHeaders ?? {})
      .map(([k, v]) => [k.toLowerCase(), v])
      .filter(([k]) => !FRAMING_HEADERS.has(k ?? ''))
      .sort(),
  )
const bodyValue = (h: Hop): string =>
  canonical(typeof h.body === 'string' ? (parseJson(h.body) ?? h.body) : (h.body ?? null))

const sameRoute = (a: Hop, b: Hop): boolean =>
  a.path === b.path && a.op.key.transport === b.op.key.transport && a.op.key.opId === b.op.key.opId
/**
 * One operation on one object with equal arguments, so only framing may differ. A differing GraphQL document is read as a
 * differing argument (it may select or pass something else): the strict side for a refusal witness.
 */
const sameOperation = (a: Hop, b: Hop): boolean =>
  sameRoute(a, b) &&
  a.op.key.method === b.op.key.method &&
  a.query === b.query &&
  bodyValue(a) === bodyValue(b) &&
  argumentHeaders(a) === argumentHeaders(b)
/** The same call shape on something else: other arguments on one path, or a path of equal depth that shares a segment. */
function sameRouteOtherObject(a: Hop, b: Hop): boolean {
  if (sameRoute(a, b)) return a.op.key.method === b.op.key.method && !sameOperation(a, b)
  const [mine, theirs] = [a.path.split('/').slice(1), b.path.split('/').slice(1)]
  return (
    a.op.key.transport === b.op.key.transport &&
    a.op.key.method === b.op.key.method &&
    mine.length === theirs.length &&
    mine.some((s, i) => s === theirs[i])
  )
}
const framingDiffers = (a: Hop, b: Hop): boolean =>
  a.ex.pathAndQuery !== b.ex.pathAndQuery ||
  canonical(a.body) !== canonical(b.body) ||
  canonical(a.ex.requestHeaders ?? {}) !== canonical(b.ex.requestHeaders ?? {})

function scalarsOf(v: unknown, into: Set<string>): Set<string> {
  if (Array.isArray(v)) for (const x of v) scalarsOf(x, into)
  else if (v !== null && typeof v === 'object') for (const x of Object.values(v)) scalarsOf(x, into)
  else if (typeof v === 'string' || typeof v === 'number') into.add(String(v))
  return into
}
const servedScalars = (h: Hop): Set<string> => scalarsOf(parseJson(h.ex.body), new Set())

type Listing = 'none' | 'prober_only' | 'both'
/**
 * The collection reads recorded around `probe`: `GET`s of one path at or above the probed resource (at it only for a
 * write, whose own address is the collection it creates into). A listing counts for the prober when it is JSON holding none
 * of the values the probe addresses, for the owner when it holds one.
 */
function listingOf(probe: Hop, hops: readonly Hop[]): Listing {
  const addressed = new Set(probe.path.split('/').filter(s => s !== ''))
  for (const [, v] of queryPairs(probe.ex.pathAndQuery)) addressed.add(v)
  scalarsOf(probe.body, addressed)
  const above = hops.filter(
    h =>
      h.ex.method === 'GET' &&
      isServed(h) &&
      parseJson(h.ex.body) !== undefined &&
      (probe.path.startsWith(`${h.path}/`) || (h.path === probe.path && probe.ex.method !== 'GET')),
  )
  let found: Listing = 'none'
  for (const mine of above.filter(h => h.actor === probe.actor)) {
    // A segment of the collection's own path addresses the collection, never an object in it.
    const words = new Set(mine.path.split('/'))
    const seen = servedScalars(mine)
    const targets = [...addressed].filter(v => !words.has(v))
    if (targets.length === 0 || targets.some(v => seen.has(v))) continue
    found = 'prober_only'
    const owned = above.filter(
      h => h.actor !== null && h.actor !== probe.actor && h.path === mine.path,
    )
    if (owned.some(h => targets.some(v => servedScalars(h).has(v)))) return 'both'
  }
  return found
}

function classifyProbe(probe: Hop, hops: readonly Hop[], population: Population): ScopeClass {
  if (probe.actor === null) return { mode: 'outside_scope_proof', reason: 'anonymous_probe' }
  if (!isServed(probe)) return { mode: 'outside_scope_proof', reason: 'probe_not_served' }
  const others = hops.filter(h => h !== probe)
  const refusals = others.filter(h => h.actor === probe.actor && isRefused(h))
  const same = refusals.filter(h => sameOperation(h, probe))
  const framed = same.filter(h => framingDiffers(h, probe))
  const selfServed = others.some(
    h => h.actor === probe.actor && isServed(h) && sameRouteOtherObject(h, probe),
  )
  const anonRefused = others.some(h => h.actor === null && isRefused(h) && sameOperation(h, probe))
  if (
    framed.some(h => h.order < probe.order) &&
    framed.some(h => h.order > probe.order) &&
    selfServed &&
    anonRefused
  )
    return { mode: 'same_operation_refusal', reason: 'framing_only_refusal_bracket' }
  if (same.length > 0) return { mode: 'effect_policy_open', reason: 'incomplete_refusal_bracket' }
  if (refusals.some(h => sameRoute(h, probe)))
    return { mode: 'effect_policy_open', reason: 'semantic_delta_requires_policy' }
  const listing = listingOf(probe, others)
  if (listing === 'both')
    return { mode: 'symmetric_collection_partition', reason: 'both_listings_recorded' }
  if (listing === 'prober_only')
    return { mode: 'effect_policy_open', reason: 'prober_listing_only' }
  const peerRefused = others.some(h => h.actor !== null && isRefused(h) && sameOperation(h, probe))
  return population === 'intra_rbac_pin' && !peerRefused
    ? { mode: 'effect_policy_open', reason: 'missing_canonical_wire_403' }
    : { mode: 'effect_policy_open', reason: 'never_refused' }
}

/** Every reason, strongest scope evidence first. */
const BY_STRENGTH: readonly ScopeClass['reason'][] = [
  'framing_only_refusal_bracket',
  'both_listings_recorded',
  'incomplete_refusal_bracket',
  'semantic_delta_requires_policy',
  'prober_listing_only',
  'never_refused',
  'missing_canonical_wire_403',
  'probe_not_served',
  'anonymous_probe',
  'no_probe',
]
const MODES: readonly ScopeClass['mode'][] = [
  'same_operation_refusal',
  'symmetric_collection_partition',
  'effect_policy_open',
  'outside_scope_proof',
]

/** The strongest class over the case's probes: an oracle pin has one, a receipt or composite may send several. */
export function classifyCase(c: CorpusCase, population: Population): ScopeClass {
  const hops = hopsOf(c)
  const arms = hops.filter(h => h.ex.arm === 'probe')
  const pinned = c.intraRbacPin?.probe
  const probes =
    pinned !== undefined
      ? hops.filter(h => h.ex.id === pinned)
      : population === 'tenancy_pin'
        ? arms.slice(0, 1)
        : arms
  let best: ScopeClass = { mode: 'outside_scope_proof', reason: 'no_probe' }
  for (const probe of probes) {
    const got = classifyProbe(probe, hops, population)
    if (BY_STRENGTH.indexOf(got.reason) < BY_STRENGTH.indexOf(best.reason)) best = got
  }
  return best
}

const CANARY = /kovo_tc_[0-9a-f]{32}/i
/** Whether the pin's anchoring owner write answered without the canary it planted (`null`: no such write). */
function nonEchoingCreateOf(c: CorpusCase): boolean | null {
  const anchor = c.exchanges?.find(x => x.id === c.tenancyPin?.anchor)
  if (anchor === undefined || anchor.method === 'GET') return null
  const planted = CANARY.exec(canonical(anchor.requestJson))?.[0]
  return planted === undefined ? null : !(anchor.body ?? '').includes(planted)
}

export function censusRowOf(text: string): CensusRow | null {
  const c = JSON.parse(text) as CorpusCase
  const population = populationOf(c)
  if (population === null || c.side === 'retest') return null
  const { mode, reason } = classifyCase(c, population)
  return {
    id: c.id,
    population,
    side: c.side,
    mode,
    reason,
    nonEchoingCreate: nonEchoingCreateOf(c),
    caseSha: createHash('sha256').update(text).digest('hex').slice(0, 16),
  }
}

export const corpusTexts = (): ReadonlyMap<string, string> =>
  new Map(
    readdirSync(CORPUS_DIR)
      .filter(f => f.endsWith('.json'))
      .sort()
      .map(f => [f.slice(0, -'.json'.length), readFileSync(join(CORPUS_DIR, f), 'utf8')]),
  )

interface Split {
  tp: number
  fp: number
}
export interface CensusSummary {
  readonly schema: 'kovo.authz-scope-census/v1'
  readonly total: Split
  readonly byMode: Readonly<Record<string, Split>>
  readonly byPopulation: Readonly<Record<string, Readonly<Record<string, Split>>>>
  readonly nonEchoingCreate: Readonly<Record<string, Split>>
}

const tally = (
  rows: readonly CensusRow[],
  key: (r: CensusRow) => string,
): Record<string, Split> => {
  const out: Record<string, Split> = {}
  for (const k of [...new Set(rows.map(key))].sort()) out[k] = { tp: 0, fp: 0 }
  for (const r of rows) out[key(r)]![r.side] += 1
  return out
}

export function summarize(rows: readonly CensusRow[]): CensusSummary {
  const modes = MODES.map(m => [m, { tp: 0, fp: 0 }] as const)
  return {
    schema: 'kovo.authz-scope-census/v1',
    total: tally(rows, () => 'all').all ?? { tp: 0, fp: 0 },
    // Every mode is listed, so an empty one reads as a measured zero.
    byMode: { ...Object.fromEntries(modes), ...tally(rows, r => r.mode) },
    byPopulation: Object.fromEntries(
      [...new Set(rows.map(r => r.population))].sort().map(p => [
        p,
        tally(
          rows.filter(r => r.population === p),
          r => `${r.mode}/${r.reason}`,
        ),
      ]),
    ),
    nonEchoingCreate: tally(
      rows.filter(r => r.nonEchoingCreate !== null),
      r => (r.nonEchoingCreate ? 'canary_absent_from_create_answer' : 'canary_echoed'),
    ),
  }
}

export function main(argv: readonly string[]): void {
  const { values } = parseArgs({ args: [...argv], options: { out: { type: 'string' } } })
  const out = values.out ?? CENSUS_DIR
  const rows = [...corpusTexts().values()].map(censusRowOf).filter(r => r !== null)
  const summary = `${JSON.stringify(summarize(rows), null, 2)}\n`
  mkdirSync(out, { recursive: true })
  writeFileSync(join(out, SUMMARY_FILE), summary)
  writeFileSync(join(out, ROWS_FILE), rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  process.stdout.write(summary)
}

if (import.meta.main) main(process.argv.slice(2))
