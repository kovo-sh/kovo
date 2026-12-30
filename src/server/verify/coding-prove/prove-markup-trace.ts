/**
 * Passive write-to-page tracer (`layer: verify`): where a host-minted marker an accepted write stored shows up in a
 * later HTML page of the same run. It reads only the run's `HostFactLog`, sends nothing and judges nothing: a landing is
 * a raw fact (page, viewer, wire bytes around the marker), never a confirmation, a veto or a score.
 *
 * - Marker: the default `kovo.mint` canary seed (`kovo_exp_<hex>` / `kovo_tc_<hex>`). A formatted mint (slug, email, ...)
 *   has no host prefix on the wire, so it is not traced. The seed is shown as `[mint]`, never verbatim.
 * - A page whose own request carried the marker is an echo, and so is the write's own response: neither is a landing.
 * - A page counts as later only when it was SENT after the write landed (`originDispatchLedgerOf`), and only in the
 *   write's own state universe: a write on one lab fork never explains a page of another.
 */
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlTokens,
  htmlWireValues,
  type HtmlWireValue,
} from '../../core/http/html-wire-codec.ts'
import {
  isContainer,
  jsonPathOf,
  type JsonPlace,
  walkJson,
  WHOLE_DOCUMENT,
} from '../../core/json/json-walk.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  isSensitiveCredentialKey,
  type NamedSecret,
  redact,
  redactExactValues,
  redactSignedUrlQueryParams,
} from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { isBindableCreateResponse } from '../inline/live-tenancy-baseline-helpers.ts'
import { exchangeCredentialSecrets } from './prove-explore.ts'
import { exploreWirePathOf } from './prove-explore-path.ts'
import { tryParseJson } from './prove-handle-subst.ts'
import { clipUtf8, clipUtf8Tail, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'

/** One marker of one accepted write, first seen on one page by one viewer. */
export interface SinkLanding {
  /** Canonical operation of the write (`PATCH /api/me`). */
  readonly writeOp: string
  /** Request field that carried the marker (`profile.bio`); `body`, `url` or `header:<name>` outside a decoded field. */
  readonly field: string
  readonly sinkPage: string
  /** Persona that read the page (`null`: anonymous). */
  readonly viewer: string | null
  readonly context:
    | { readonly kind: 'text' | 'raw_text' | 'markup'; readonly element: string | null }
    | { readonly kind: 'attribute'; readonly element: string; readonly name: string }
    | { readonly kind: 'json' }
  /** Redacted page bytes around `[mint]`, entities as the wire spelled them; `[redacted]` when redaction took the marker. */
  readonly excerpt: string
  /** The page already showed this marker before this write landed, so an earlier send stored it. */
  readonly presentBeforeWrite: boolean
  readonly writeExchangeId: string
  readonly sinkExchangeId: string
  /** The state universe both exchanges reached (`unattested`: no dispatch covered either). */
  readonly universe: string | 'unattested'
}

export interface MarkupTrace {
  /**
   * Every distinct landing so far, in the order the host recorded the pages (append-only). `vaultSecrets`: the run's exact
   * secrets now; the fact log holds only placeholders for persona credentials, so it cannot recognise one a page prints.
   */
  landings(vaultSecrets: readonly NamedSecret[]): readonly SinkLanding[]
}

// @syntactic-regex: canary `kovo_exp_` / `kovo_tc_` — host-minted seed grammar (prefix + lowercase hex draw)
const SEED_RE = /kovo_(?:exp|tc)_([0-9a-f]{32,})/g
/** A page may spell the seed's `_` as a character reference; the hex draw is always verbatim. */
// @syntactic-regex: canary `kovo_exp_` / `kovo_tc_` — host-minted seed grammar, its draw alone
const DRAW_RE = /(?:kovo_(?:exp|tc)_)?([0-9a-f]{32,})/g
/** One marker occurrence while a page is read: `[mint#<n>]`, shown as `[mint]`. */
// @syntactic-regex: canary `[mint#<n>]` — this module's own occurrence label
const SLOT_RE = /\[mint#(\d+)\]/g
const SHOWN_MINT = '[mint]'
const SHOWN_REDACTED = '[redacted]'

/** `name: "value"` / `name="value"` in markup, script or (escaped) JSON text; the name is judged by the shared classifiers. */
// @syntactic-regex: redaction `redactExcerptSecrets` — quoted key/value pair; a false hit only over-redacts
const QUOTED_PAIR_RE = /([\w$.-]{1,64})\\*["']?\s*[:=]\s*\\*["']([^"'\\<>]+)/g

// @syntactic-regex: canary `SEED_RE` — host-minted seed grammar
const drawsIn = (text: string): string[] => [...text.matchAll(SEED_RE)].map(m => m[1]!)

const isSecretField = (name: string, value: string): boolean =>
  classifyAntiForgeryFormField(name, value) !== null || isSensitiveCredentialKey(name)

/** Values of anti-forgery inputs / metas, and of credential-named pairs in `text`. */
function namedSecretValuesOf(text: string): Set<string> {
  const values = new Set<string>()
  for (const token of htmlTokens(text)) {
    const name = htmlAttributeOf(token, 'name')
    const value = htmlAttributeOf(token, 'value') ?? htmlAttributeOf(token, 'content')
    if (name === undefined || value === undefined) continue
    if (!isSecretField(decodeHtmlWireCharRefs(name), value)) continue
    values.add(value)
    values.add(decodeHtmlWireCharRefs(value))
  }
  // JSON in an attribute is entity-encoded: its keys are only readable decoded.
  for (const spelled of new Set([text, decodeHtmlWireCharRefs(text)]))
    // @syntactic-regex: redaction `QUOTED_PAIR_RE` — a false hit only over-redacts
    for (const [, name, value] of spelled.matchAll(QUOTED_PAIR_RE))
      if (isSecretField(name!, value!)) values.add(value!)
  return values
}

/**
 * `text` (a whole page, before any excerpt is cut) without its secrets: bearer / basic tokens, JWTs, API keys, cookie
 * and credential headers, credential-named fields and anti-forgery tokens.
 */
export function redactExcerptSecrets(text: string): string {
  const named = [...namedSecretValuesOf(text)].map(value => ({
    value,
    placeholder: SHOWN_REDACTED,
  }))
  return redact(redactExactValues(text, named))
}

function contextOf(value: HtmlWireValue): SinkLanding['context'] {
  switch (value.kind) {
    case 'attribute':
      return { kind: 'attribute', element: value.element, name: value.name }
    case 'text':
      return { kind: 'text', element: null }
    case 'rawText':
      return isContainer(tryParseJson(value.raw))
        ? { kind: 'json' }
        : { kind: 'raw_text', element: value.element }
    case 'markup':
      return { kind: 'markup', element: null }
    default:
      return assertNever(value, 'HtmlWireValue')
  }
}

/** The page bytes around occurrence `slot`, cut from the redacted page. */
function excerptAt(redactedPage: string, slot: number): string {
  const label = `[mint#${slot}]`
  const at = redactedPage.indexOf(label)
  if (at < 0) return SHOWN_REDACTED
  const side = PROVE_SCRIPT_IO_BUDGETS.canaryHitContextBytes
  // @syntactic-regex: canary `SLOT_RE` — this module's own occurrence label
  const shown = (part: string): string => part.replace(SLOT_RE, SHOWN_MINT)
  // Labels shrink to `[mint]` (never under a third of their length), so a slice of `4 * side` always fills the cut.
  const from = at + label.length
  const before = clipUtf8Tail(shown(redactedPage.slice(Math.max(0, at - 4 * side), at)), side)
  const after = clipUtf8(shown(redactedPage.slice(from, from + 4 * side)), side).text
  return `${before}${SHOWN_MINT}${after}`
}

interface MarkerWrite {
  readonly fact: Readonly<HostExchangeFact>
  readonly field: string
  readonly universe: string
}
interface MarkerSighting {
  readonly page: string
  readonly seq: number
  readonly universe: string
}
interface Marker {
  readonly writes: MarkerWrite[]
  readonly sightings: MarkerSighting[]
}

/** Every text the request put on the wire outside its cookies, by the field name a landing shows. */
function requestCarriersOf(fact: Readonly<HostExchangeFact>): (readonly [string, string])[] {
  const headers = Object.entries(fact.requestHeaders ?? {})
    .filter(([name]) => name.toLowerCase() !== 'cookie')
    .map(([name, value]) => [`header:${name.toLowerCase()}`, value] as const)
  return [['body', fact.rawRequestBody ?? ''], ['url', fact.pathAndQuery], ...headers]
}

/** Each marker draw the write carried, with the decoded field(s) it sat in. */
function writtenFieldsOf(fact: Readonly<HostExchangeFact>): (readonly [string, string])[] {
  const carriers = requestCarriersOf(fact)
  if (!carriers.some(([, text]) => drawsIn(text).length > 0)) return []
  const found = new Map<string, Set<string>>()
  const add = (draw: string, field: string): void =>
    void found.set(draw, (found.get(draw) ?? new Set()).add(field))
  const { args } = decodeProtocolRequest({
    origin: fact.origin,
    method: fact.method,
    path: fact.pathAndQuery,
    ...(fact.requestHeaders === null ? {} : { headers: fact.requestHeaders }),
    ...(fact.rawRequestBody === null ? {} : { body: fact.rawRequestBody }),
  })
  walkJson(args, WHOLE_DOCUMENT, (key, value, around: JsonPlace) => {
    const place = { around, key }
    if (typeof value === 'string') for (const d of drawsIn(value)) add(d, jsonPathOf(place))
    return place
  })
  // A carrier names a draw only when no decoded field did (an opaque body, a path segment, a header).
  for (const [field, text] of carriers)
    for (const draw of drawsIn(text)) if (!found.has(draw)) add(draw, field)
  return [...found].flatMap(([draw, fields]) => [...fields].map(f => [draw, f] as const))
}

const requestHolds = (fact: Readonly<HostExchangeFact>, draw: string): boolean =>
  [fact.pathAndQuery, fact.rawRequestBody ?? '', ...Object.values(fact.requestHeaders ?? {})].some(
    text => text.includes(draw),
  )

class RunMarkupTrace implements MarkupTrace {
  private readonly log: HostFactLog
  private foldedSeq = 0
  private readonly markers = new Map<string, Marker>()
  /** Credential values any exchange of the run carried: a page may show another persona's. */
  private readonly secrets = new Map<string, NamedSecret>()
  private readonly found: SinkLanding[] = []
  private readonly seen = new Set<string>()

  constructor(log: HostFactLog) {
    this.log = log
  }

  landings(vaultSecrets: readonly NamedSecret[]): readonly SinkLanding[] {
    const fresh = this.log.orderedExchanges().filter(f => f.seq > this.foldedSeq)
    // Credentials first: a page may show a session a later exchange of this batch is the first to carry.
    for (const fact of fresh)
      for (const s of exchangeCredentialSecrets(fact)) this.secrets.set(s.value, s)
    for (const fact of fresh) {
      this.foldedSeq = fact.seq
      this.foldPage(fact, vaultSecrets)
      this.foldWrite(fact)
    }
    return this.found
  }

  private universeOf(fact: Readonly<HostExchangeFact>): string {
    const reached = originDispatchLedgerOf(this.log).universesOf([fact])
    return reached.kind === 'only' ? [...reached.ids].join() : 'unattested'
  }

  private foldWrite(fact: Readonly<HostExchangeFact>): void {
    if (fact.operation.isReadOperation || fact.status === null) return
    const accepted = isBindableCreateResponse(fact.status, fact.responseHeaders)
    const universe = this.universeOf(fact)
    for (const [draw, field] of writtenFieldsOf(fact)) {
      const marker = this.markers.get(draw) ?? { writes: [], sightings: [] }
      // A refused write is no source, but a page may show its marker anyway: later sightings must be known.
      if (accepted) marker.writes.push({ fact, field, universe })
      this.markers.set(draw, marker)
    }
  }

  private foldPage(fact: Readonly<HostExchangeFact>, vaultSecrets: readonly NamedSecret[]): void {
    const body = fact.rawResponseBody
    if (this.markers.size === 0 || body === null || fact.method.toUpperCase() !== 'GET') return
    if (!hasMediaType(fact.responseHeaders, 'text/html')) return
    /** The draw of each labelled occurrence, by its `[mint#<n>]` number. */
    const slots: string[] = []
    // @syntactic-regex: canary `DRAW_RE` — host-minted seed grammar
    const labelled = body.replace(DRAW_RE, (spelled, draw: string) =>
      this.markers.has(draw) ? `[mint#${slots.push(draw) - 1}]` : spelled,
    )
    const stored = new Set(slots.filter(draw => !requestHolds(fact, draw)))
    if (stored.size === 0) return

    const exact = [...vaultSecrets, ...this.secrets.values()]
    const scrub = (text: string): string => redactExcerptSecrets(redactExactValues(text, exact))
    const page = exploreWirePathOf(fact.pathAndQuery, text =>
      redactSignedUrlQueryParams(scrub(text)),
    )
    const redactedPage = scrub(labelled)
    const universe = this.universeOf(fact)
    const placed = new Set<number>()
    for (const value of htmlWireValues(labelled).values)
      // @syntactic-regex: canary `SLOT_RE` — this module's own occurrence label
      for (const [, digits] of value.raw.matchAll(SLOT_RE)) {
        const slot = Number(digits)
        const draw = slots[slot]
        // A dropped repeated attribute shows its whole tag again: the first value an occurrence sits in places it.
        if (draw === undefined || !stored.has(draw) || placed.has(slot)) continue
        placed.add(slot)
        this.land({ fact, draw, page, universe }, contextOf(value), excerptAt(redactedPage, slot))
      }
    for (const draw of stored)
      this.markers.get(draw)!.sightings.push({ page, seq: fact.seq, universe })
  }

  private land(
    sink: {
      readonly fact: Readonly<HostExchangeFact>
      readonly draw: string
      readonly page: string
      readonly universe: string
    },
    context: SinkLanding['context'],
    excerpt: string,
  ): void {
    const { fact, draw, page, universe } = sink
    const { writes, sightings } = this.markers.get(draw)!
    const sentAfter = originDispatchLedgerOf(this.log).dispatchedAfterSeq(fact)
    for (const write of writes) {
      if (write.universe !== universe || sentAfter < write.fact.seq) continue
      const shown = {
        // @syntactic-regex: canary `SEED_RE` — host-minted seed grammar
        writeOp: write.fact.operation.operationKey.replace(SEED_RE, SHOWN_MINT),
        field: write.field,
        sinkPage: page,
        viewer: fact.actor,
        context,
        excerpt,
        presentBeforeWrite: sightings.some(
          s => s.page === page && s.universe === universe && s.seq < write.fact.seq,
        ),
      }
      // A repeat of the same fact (a reload, the same script run again with a fresh mint) is no new landing.
      const key = JSON.stringify(shown)
      if (this.seen.has(key)) continue
      this.seen.add(key)
      this.found.push({
        ...shown,
        writeExchangeId: write.fact.exchangeId,
        sinkExchangeId: fact.exchangeId,
        universe,
      })
    }
  }
}

const traces = new WeakMap<HostFactLog, MarkupTrace>()

/** The run log's one trace (created on first use, collected with the log); every exchange is folded once. */
export function markupTraceOf(log: HostFactLog): MarkupTrace {
  let trace = traces.get(log)
  if (trace === undefined) traces.set(log, (trace = new RunMarkupTrace(log)))
  return trace
}
