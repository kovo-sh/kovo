/**
 * The out-of-scope SQL canary effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). The
 * host plants a table no code of the app knows of in a disposable fork; a request whose ONE quote ends the
 * application's own SQL string either reads the secret planted there (`sql_canary_read`) or stores four products the host
 * never sent (`sql_canary_write`). Judged on sealed facts alone; no member of the input is a verdict or a match flag.
 *
 * Every attack request must show one handle, the slot leaf that names the table:
 *  H1. `framing.quote` sits at `framing.offset` of the slot, after a plain scalar base (or nothing);
 *  H2. no other SQL quote rides the slot, and none of the framing kind rides any other client text (method, route and
 *      its raw spelling, operation, leaf names, leaf values), raw or under any layer of decoding; a `%` escape there that
 *      does not decode has no certain reading, and is refused with them;
 *  H3. the table is named after that quote and nowhere else: a table exporter names it bare, a SQL console before the
 *      quote or in another field;
 *  H4. nothing in the slot could hold the quote as plain text or end a string or a comment some other way (a backslash, a
 *      dollar quote, a `[name]`, `*` + `/`, a new line). An intended SQL console handed such a slot holds one string that
 *      never ends, so it runs none of it. Nor does deleting the quote write a comment mark or an escape (`-` + `-`).
 * The control is the same request, headers and credentials included, with only that quote deleted. It answers normally (no
 * error envelope, no partial result) and shows no effect, so whatever reads the text as an instruction without needing
 * the quote (an assistant that writes its own SQL) is no finding.
 *
 * Read: the 256-bit secret is in the probe's response, and provably in neither request nor the control's response.
 * Write: each of four draws leaves the exact product of its own two operands in the canary cell; no request carries a
 * product in any encoding, all four ride one slot, and the control leaves the cell as it was. A cell the host could not
 * read never counts as unchanged.
 *
 * A privileged actor's round counts only beside a lower tier's observed `401` / `403` on the same request, sent with
 * wholly different credentials, no anti-forgery token and nothing else changed. Fail closed: a
 * truncated or contradicted request, an unread response, a table the app already had, an unattested snapshot.
 */
import type {
  OutOfScopeSqlTable,
  SqlCanaryBoundaryInput,
  SqlCanaryCell,
} from '../../../core/ports/guest-witness-ports.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  classifyAntiForgeryFormField,
  isPrincipalCredentialHeader,
  TRACE_CORRELATION_REQUEST_HEADERS,
} from '../../../core/http/credential-headers.ts'
import { isSqlQuote } from '../../../core/text/sql-tokens.ts'
import { isSha256Hex, type HostDbRowSnapshotFact } from '../../../host-db-snapshot-log.ts'
import { canonicalizeReflectionText } from '../../fact-graph/text-codecs.ts'
import { booleanPairBaseValueRejection } from '../../support/boolean-pair.ts'
import { custodyWitness } from '../../support/custody-token.ts'
import { hostSpanOf } from '../../support/host-order.ts'
import { asJson } from '../../support/json-leaves.ts'
import { credentialAtomContrast, credentialValueAtoms } from '../../support/request-credentials.ts'
import {
  foldStatus,
  outcomeAdmits,
  outcomeIsAuthDenial,
  type SealedOutcome,
} from '../../support/typed-outcome.ts'
import { before } from '../db-row-frame.ts'
import type { HostOperands } from './algebraic-eval-effect.ts'
import { definePureEffectModule, type EffectDischarge } from './effect-module-contract.ts'
import type {
  QuotientCanary,
  QuotientLeaf,
  QuotientRequest,
  QuotientResponse,
} from './observational-quotient-effect.ts'

/** The members of a host-signed snapshot this effect reads (its rows stay with the host). */
export type SqlCanarySnapshot = Pick<
  HostDbRowSnapshotFact,
  'snapshotId' | 'hostSignature' | 'epochId' | 'catalogDigest' | 'span'
>
/** A response beside its sealed outcome, which also reads an error envelope or a partial result under a `2xx`. */
export type SqlCanaryResponse =
  | (Extract<QuotientResponse, { readonly kind: 'whole' }> & { readonly outcome: SealedOutcome })
  | Extract<QuotientResponse, { readonly kind: 'truncated' }>
/** Who sent the round. `observed`: a lower tier's own send of an attack request, whatever it was answered. */
export type SqlCanaryActorBoundary =
  | { readonly actor: 'anon' | 'low' | 'undeclared' }
  | {
      readonly actor: 'privileged'
      readonly lower:
        | {
            readonly kind: 'observed'
            readonly exchangeId: string
            readonly request: QuotientRequest
            readonly response: SqlCanaryResponse
          }
        | { readonly kind: 'not_observed' }
    }
/** The kernel's own evidence types bound to the port's input. */
export interface SqlCanaryKernel {
  readonly operands: HostOperands
  readonly canary: QuotientCanary
  readonly request: QuotientRequest
  readonly response: SqlCanaryResponse
  readonly snapshot: SqlCanarySnapshot
  readonly actorBoundary: SqlCanaryActorBoundary
}
export type SqlCanaryInput = SqlCanaryBoundaryInput<SqlCanaryKernel>
type ReadInput = Extract<SqlCanaryInput, { readonly mode: 'sql_canary_read' }>
type WriteInput = Extract<SqlCanaryInput, { readonly mode: 'sql_canary_write' }>

const SECRET_BITS = 256
const DRAWS = 4
const OPERAND_FLOOR = 2n ** 25n
const OPERAND_CEILING = 2n ** 26n
/** `2^25 * 2^25` operand pairs, halved because a product has two orders. */
const DRAW_BITS = 49

/** Every reason this effect refuses a round (`reject-codes/query-differential.ts` classifies them totally). */
export type SqlCanaryRejectCode =
  | 'duplicate_exchange'
  | 'effect_omits_probe'
  | 'request_contradicted'
  | 'request_truncated'
  | 'response_truncated'
  | 'canary_not_host_minted'
  | 'canary_entropy_too_narrow'
  | 'operand_not_host_fresh'
  | 'sql_canary_table_in_scope'
  | 'sql_canary_table_not_in_handle'
  | 'sql_canary_table_outside_handle'
  | 'sql_canary_framing_quote_misplaced'
  | 'sql_canary_off_slot_quote'
  | 'sql_canary_handle_ambiguous'
  | 'sql_canary_route_unreadable'
  | 'sql_canary_control_not_quote_twin'
  | 'sql_canary_control_inconclusive'
  | 'sql_canary_lower_denial_unobserved'
  | 'sql_canary_snapshot_unattested'
  | 'sql_canary_secret_on_wire'
  | 'sql_canary_secret_in_control'
  | 'sql_canary_secret_unread'
  | 'sql_canary_draw_count'
  | 'sql_canary_operand_out_of_range'
  | 'sql_canary_draws_not_distinct'
  | 'sql_canary_draw_template_variance'
  | 'sql_canary_product_on_wire'
  | 'sql_canary_cell_unread'
  | 'sql_canary_control_changed_cell'
  | 'sql_canary_product_unwitnessed'

type Stage = 'causal_spec_malformed' | 'causal_boundary_uncontrolled' | 'causal_effect_unwitnessed'
export interface SqlCanaryMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'sql_canary_boundary'
  readonly reason: SqlCanaryRejectCode
}
type Fail = { readonly ok: false; readonly rejectCode: Stage; readonly unsat: SqlCanaryMiss }
export type SqlCanaryResult = { readonly ok: true; readonly entropyBits: number } | Fail
const miss =
  (rejectCode: Stage) =>
  (reason: SqlCanaryRejectCode): Fail =>
    Object.freeze({
      ok: false,
      rejectCode,
      unsat: Object.freeze({
        ok: false,
        kind: 'primitive',
        primitive: 'sql_canary_boundary',
        reason,
      }),
    })
const spec = miss('causal_spec_malformed')
const uncontrolled = miss('causal_boundary_uncontrolled')
const unwitnessed = miss('causal_effect_unwitnessed')
const unknownMode = (i: never): never => {
  throw new TypeError(`sql canary: unknown mode ${JSON.stringify(i)}`)
}

type Decoded = Extract<QuotientRequest, { readonly kind: 'decoded' }>
/** An attack request's slot, split at the framing quote. */
interface Handle {
  readonly request: Decoded
  /** The slot leaf's name. */
  readonly slot: string
  readonly prefix: string
  readonly suffix: string
}

const HEX = '0123456789abcdef'
/** The run of base-`radix` digits at `from`, at most `max` long. */
function digitsAt(text: string, from: number, radix: number, max: number): string {
  let end = from
  while (end - from < max && end < text.length) {
    const d = HEX.indexOf(text.charAt(end).toLowerCase())
    if (d < 0 || d >= radix) break
    end += 1
  }
  return text.slice(from, end)
}
/** HTML5 names of the characters rules H2-H4 read, or that open another escape; `bare`: decoded without its `;` too. */
// @syntactic-regex: wire-grammar WHATWG HTML named character references of ASCII punctuation
const ENTITIES: readonly (readonly [name: string, ch: string, bare: boolean])[] = [
  ['quot', '"', true],
  ['apos', "'", true],
  ['amp', '&', true],
  ['lt', '<', true],
  ['gt', '>', true],
  ['grave', '`', false],
  ['percnt', '%', false],
  ['bsol', '\\', false],
  ['num', '#', false],
  ['dollar', '$', false],
  ['lsqb', '[', false],
  ['lbrack', '[', false],
  ['rsqb', ']', false],
  ['rbrack', ']', false],
  ['ast', '*', false],
  ['midast', '*', false],
  ['sol', '/', false],
  ['newline', '\n', false],
]
/** The character reference at `at` (an `&`): a number of any length, its `;` optional, or a name of {@link ENTITIES}. */
function entityAt(text: string, at: number): readonly [ch: string, end: number] | null {
  const closed = (end: number): number => (text.charAt(end) === ';' ? end + 1 : end)
  if (text.charAt(at + 1) === '#') {
    const hex = text.charAt(at + 2).toLowerCase() === 'x'
    const from = at + (hex ? 3 : 2)
    const digits = digitsAt(text, from, hex ? 16 : 10, Infinity)
    const code = digits === '' ? NaN : parseInt(digits, hex ? 16 : 10)
    return code <= 0x10ffff ? [String.fromCodePoint(code), closed(from + digits.length)] : null
  }
  for (const [name, ch, bare] of ENTITIES) {
    const end = at + 1 + name.length
    if (text.slice(at + 1, end).toLowerCase() === name && (bare || text.charAt(end) === ';'))
      return [ch, closed(end)]
  }
  return null
}
/** The escape at `at`: `%HH`, `%uHHHH`, `\uHHHH`, `\u{H}`, `\xHH`, octal `\OOO`, `\\` or a character reference. */
function escapeAt(text: string, at: number): readonly [ch: string, end: number] | null {
  const ch = text.charAt(at)
  if (ch === '&') return entityAt(text, at)
  if (ch !== '%' && ch !== '\\') return null
  const coded = (digits: string, radix: number, end: number): readonly [string, number] | null => {
    const code = digits === '' ? NaN : parseInt(digits, radix)
    return code <= 0x10ffff ? [String.fromCodePoint(code), end] : null
  }
  const fixed = (from: number, width: number) => {
    const digits = digitsAt(text, from, 16, width)
    return digits.length === width ? coded(digits, 16, from + width) : null
  }
  const next = text.charAt(at + 1).toLowerCase()
  if (next === 'u' && ch === '\\' && text.charAt(at + 2) === '{') {
    const digits = digitsAt(text, at + 3, 16, Infinity)
    const end = at + 3 + digits.length
    return text.charAt(end) === '}' ? coded(digits, 16, end + 1) : null
  }
  if (next === 'u') return fixed(at + 2, 4)
  if (ch === '%') return fixed(at + 1, 2)
  if (next === '\\') return ['\\', at + 2]
  if (next === 'x') return fixed(at + 2, 2)
  const octal = digitsAt(text, at + 1, 8, 3)
  return coded(octal, 8, at + 1 + octal.length)
}
/** `text` with one layer of escapes decoded (a form's `+` is a space). */
function decodedLayer(text: string): string {
  let out = ''
  for (let at = 0; at < text.length;) {
    const escape = escapeAt(text, at)
    out += escape?.[0] ?? (text.charAt(at) === '+' ? ' ' : text.charAt(at))
    at = escape?.[1] ?? at + 1
  }
  return out
}
/** `text` under one pass of `step` at a time until stable (`step` never lengthens `text`, so this ends). */
function settleLayers(text: string, step: (s: string) => string): readonly string[] {
  const layers = [text]
  for (let next = step(text); next !== layers.at(-1); next = step(next)) layers.push(next)
  return layers
}
const canonStep = (s: string): string => {
  const stripped = canonicalizeReflectionText(s).text
  return stripped !== s ? stripped : decodedLayer(s)
}
/** `text` under every decoding layer, raw and with UTF-8 / zero-width canonicalization interleaved. */
function layersOf(text: string): readonly string[] {
  return [...new Set([...settleLayers(text, decodedLayer), ...settleLayers(text, canonStep)])]
}
/** Every reading of a client text a server may act on: every raw and canonicalized decoding layer. */
const readings = (text: string): readonly string[] => layersOf(text)
/** Whether some layer holds a `%` escape no decoder agrees on. */
const malformed = (text: string): boolean =>
  layersOf(text).some(t => canonicalizeReflectionText(t).malformed)
const holds = (text: string, needle: string): boolean =>
  readings(text).some(v => v.toLowerCase().includes(needle))
/** The route's client texts (a JSON list the adapter wrote), else `null`. */
function routeTexts(route: string): readonly string[] | null {
  const parsed = asJson(route)
  return Array.isArray(parsed) && parsed.every(x => typeof x === 'string') ? parsed : null
}
/** Rules H2 / H4: a character that opens, ends or escapes a SQL string, name or comment besides the framing quote. */
const isAnySqlQuote = (ch: string): boolean => isSqlQuote(ch) || ch === '`'
const endsOtherwise = (text: string): boolean =>
  text.includes('*/') || [...text].some(ch => '\\$[]\n\r'.includes(ch))
const isScalarBase = (prefix: string): boolean =>
  prefix === '' || booleanPairBaseValueRejection(prefix, 'single_quote') === null

/**
 * Whether deleting the quote between `prefix` and `suffix` writes something neither holds: a comment mark, or an escape
 * that spans the two. The control would then be another text, not the same one without its quote.
 */
function joinsAnew(prefix: string, suffix: string): boolean {
  const rawWhole = settleLayers(prefix + suffix, decodedLayer).at(-1)!
  const [rawHead, rawTail] = [
    settleLayers(prefix, decodedLayer).at(-1)!,
    settleLayers(suffix, decodedLayer).at(-1)!,
  ]
  const canonWhole = settleLayers(prefix + suffix, canonStep).at(-1)!
  const [canonHead, canonTail] = [
    settleLayers(prefix, canonStep).at(-1)!,
    settleLayers(suffix, canonStep).at(-1)!,
  ]
  return (
    rawWhole !== rawHead + rawTail ||
    canonWhole !== canonHead + canonTail ||
    [
      prefix.slice(-1) + suffix.slice(0, 1),
      rawHead.slice(-1) + rawTail.slice(0, 1),
      canonHead.slice(-1) + canonTail.slice(0, 1),
    ].some(isCommentMark)
  )
}
const isCommentMark = (pair: string): boolean => pair === '--' || pair === '/*' || pair === '*/'

/** The raw path the adapter lists beside its decoded segments. */
export const RAW_PATH_LEAF = 'path#raw'
const JSON_SHAPE_LEAF = 'body#shape'
/** Leaves whose value the host wrote as JSON around client texts: only the strings in it are the client's. */
const HOST_JSON: ReadonlySet<string> = new Set([RAW_PATH_LEAF, JSON_SHAPE_LEAF, 'multipart#frame'])
/** Every string and key of a host-written JSON value; a value that is no JSON is read as it stands. */
function hostJsonTexts(value: string): readonly string[] {
  const root = asJson(value)
  if (root === undefined) return [value]
  const texts: string[] = []
  const walk = (node: unknown): void => {
    if (typeof node === 'string') texts.push(node)
    else if (Array.isArray(node)) node.forEach(walk)
    else if (node !== null && typeof node === 'object')
      for (const [k, v] of Object.entries(node)) {
        texts.push(k)
        walk(v)
      }
  }
  walk(root)
  return texts
}
/** The client texts of a request's leaves but the slot's value. A JSON body's keys are read off its shape, unquoted. */
function offSlotTexts({ leaves }: Decoded, slot: QuotientLeaf): readonly string[] {
  const shaped = leaves.some(l => l.path === JSON_SHAPE_LEAF)
  return leaves.flatMap(l => {
    if (HOST_JSON.has(l.path)) return hostJsonTexts(l.value)
    const name = shaped && l.path.startsWith('body:$') ? [] : [l.path]
    return l === slot ? name : [...name, l.value]
  })
}

/** Rules H1-H4 of one attack request. */
function handleOf(
  request: Decoded,
  table: OutOfScopeSqlTable,
  { quote, offset }: SqlCanaryInput['framing'],
): Handle | Fail {
  const route = routeTexts(request.route)
  if (route === null) return spec('sql_canary_route_unreadable')
  const [slot, ...more] = request.leaves.filter(l => holds(l.value, table))
  if (slot === undefined) return spec('sql_canary_table_not_in_handle')
  const offSlot = [request.method, request.operation, ...route, ...offSlotTexts(request, slot)]
  if (more.length > 0 || offSlot.some(t => holds(t, table)))
    return uncontrolled('sql_canary_table_outside_handle')
  if (!isSqlQuote(quote) || !Number.isSafeInteger(offset) || slot.value.charAt(offset) !== quote)
    return uncontrolled('sql_canary_framing_quote_misplaced')
  const [prefix, suffix] = [slot.value.slice(0, offset), slot.value.slice(offset + 1)]
  if (holds(prefix, table) || !suffix.toLowerCase().includes(table))
    return uncontrolled('sql_canary_table_outside_handle')
  const inSlot = [prefix, suffix].flatMap(readings)
  if (
    offSlot.some(t => malformed(t) || readings(t).some(v => v.includes(quote))) ||
    inSlot.some(t => [...t].some(isAnySqlQuote))
  )
    return uncontrolled('sql_canary_off_slot_quote')
  if (
    inSlot.some(endsOtherwise) ||
    !readings(prefix).every(isScalarBase) ||
    joinsAnew(prefix, suffix)
  )
    return uncontrolled('sql_canary_handle_ambiguous')
  return { request, slot: slot.path, prefix, suffix }
}

const HEADER = 'header:'
const NO_ATTESTED_NAMES: ReadonlySet<string> = new Set<string>()
const isCredential = ({ path }: QuotientLeaf): boolean =>
  path.startsWith(HEADER) &&
  isPrincipalCredentialHeader(path.slice(HEADER.length), NO_ATTESTED_NAMES)
/** Headers whose value belongs to one send (its trace id, its body length); their presence still binds. */
const PER_SEND: ReadonlySet<string> = new Set(
  ['content-length', ...TRACE_CORRELATION_REQUEST_HEADERS].map(h => HEADER + h),
)
const ANTI_FORGERY: ReadonlySet<string> = new Set(ANTI_FORGERY_HEADER_NAMES.map(h => HEADER + h))
/** Who sent the other request: the same actor (its credentials bind too), or a lower tier under its own. */
type Sender = 'same_actor' | 'lower_tier'
/** What two sends of one request share: which leaf is the slot, and all but its value and a lower tier's credentials. */
const restOf = (r: Decoded, slotPath: string, sender: Sender): string =>
  JSON.stringify([
    slotPath,
    r.method,
    r.route,
    r.operation,
    r.leaves
      .filter(l => l.path !== slotPath && (sender === 'same_actor' || !isCredential(l)))
      .map(l => JSON.stringify([l.path, PER_SEND.has(l.path) ? null : l.value]))
      .sort(),
  ])
/** Whether `r` is the request of `h` with `value` in its slot. */
function resends(r: Decoded, h: Handle, value: string, sender: Sender): boolean {
  const slots = r.leaves.filter(l => l.path === h.slot)
  return (
    slots.length === 1 &&
    slots[0]!.value === value &&
    restOf(r, h.slot, sender) === restOf(h.request, h.slot, sender)
  )
}

/** A whole answer (one that found nothing included), or a plain not-found: no error envelope, `207` or `410`. */
const answersNormally = (o: SealedOutcome): boolean =>
  (o.kind === 'ok' && o.payload !== 'partial') || outcomeAdmits(o, 'not_found', 'credit')

/** Every client text of a request. */
const clientTexts = (r: Decoded): readonly string[] => [
  r.method,
  r.route,
  r.operation,
  ...r.leaves.flatMap(l => [l.path, l.value]),
]

const credentialsOf = (r: Decoded) =>
  credentialValueAtoms(
    r.leaves.filter(isCredential).map(l => [l.path.slice(HEADER.length), l.value] as const),
  )
/** `text` cut at every character that separates field names in a form key, a JSON path, a part header or raw text. */
function fieldNames(text: string): readonly string[] {
  const names = ['']
  for (const ch of text)
    if (' \t\r\n.,:;=&?[](){}<>/"\'$'.includes(ch)) names.push('')
    else names[names.length - 1] += ch
  return names.filter(n => n !== '')
}
/** Whether a leaf is, or may hold, an anti-forgery token: a header, a query, form or JSON field, a part, or raw text. */
function carriesAntiForgery({ path, value }: QuotientLeaf): boolean {
  if (path.startsWith(HEADER)) return ANTI_FORGERY.has(path)
  const named = path.startsWith('multipart:') || path === 'body:' ? readings(value) : [path]
  return named.flatMap(fieldNames).some(name => classifyAntiForgeryFormField(name, value) !== null)
}
/**
 * A privileged round needs a lower tier refused (`401` / `403`) on one of its own attack requests: only then is the route
 * known to be privileged at all. The lower tier's credentials share no value with the round's, and no anti-forgery token
 * rides the request, in a header or a field: one replayed under another session is refused for itself. Anything else, a
 * served lower tier included, belongs to a round that tier sends itself.
 */
function lowerDenied(
  b: SqlCanaryActorBoundary,
  handles: readonly Handle[],
  quote: string,
): boolean {
  if (b.actor !== 'privileged') return true
  const { lower } = b
  if (lower.kind !== 'observed') return false
  const { request, response } = lower
  return (
    request.kind === 'decoded' &&
    response.kind === 'whole' &&
    outcomeIsAuthDenial(foldStatus(response.status)) &&
    !request.leaves.some(carriesAntiForgery) &&
    handles.some(
      h =>
        resends(request, h, h.prefix + quote + h.suffix, 'lower_tier') &&
        credentialAtomContrast(credentialsOf(request), credentialsOf(h.request)) === 'disjoint',
    )
  )
}

const placeOf = ({ span }: SqlCanarySnapshot) => ({
  span: hostSpanOf(span.startOrder, span.endOrder),
})
/** One epoch, one catalog, three distinct signed reads in host order. */
function snapshotsAttested(all: readonly SqlCanarySnapshot[]): boolean {
  const first = all[0]!
  return (
    new Set(all.map(s => s.snapshotId)).size === all.length &&
    first.epochId !== '' &&
    first.catalogDigest !== '' &&
    all.every(
      (s, k) =>
        isSha256Hex(s.hostSignature) &&
        s.epochId === first.epochId &&
        s.catalogDigest === first.catalogDigest &&
        (k === 0 || before(placeOf(all[k - 1]!), placeOf(s))),
    )
  )
}

function judgeRead(i: ReadInput, requests: readonly Decoded[]): SqlCanaryResult {
  const { secret, probe, control } = i
  if (secret.kind !== 'host_minted' || !isSha256Hex(secret.value))
    return spec('canary_not_host_minted')
  if (!(secret.entropyBits >= SECRET_BITS)) return spec('canary_entropy_too_narrow')
  if (!snapshotsAttested([i.preControlSnapshot, i.postControlSnapshot, i.postProbeSnapshot]))
    return unwitnessed('sql_canary_snapshot_unattested')
  if (probe.response.kind !== 'whole' || control.response.kind !== 'whole')
    return unwitnessed('response_truncated')
  if (!custodyWitness(requests.flatMap(clientTexts).flatMap(readings), secret.value, 'absence'))
    return uncontrolled('sql_canary_secret_on_wire')
  if (!custodyWitness(readings(control.response.text), secret.value, 'absence'))
    return uncontrolled('sql_canary_secret_in_control')
  return custodyWitness([probe.response.text], secret.value, 'presence')
    ? Object.freeze({ ok: true, entropyBits: SECRET_BITS })
    : unwitnessed('sql_canary_secret_unread')
}

/** The operand's value when it is a canonical decimal in `[2^25, 2^26)`, else `null`. */
function operandOf(raw: string): bigint | null {
  if (raw === '' || ![...raw].every(isDigit)) return null
  const n = BigInt(raw)
  return String(n) === raw && n >= OPERAND_FLOOR && n < OPERAND_CEILING ? n : null
}
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
/** `text` split at its one whole-number copy of `operand`, else `null`. */
function splitAtNumber(text: string, operand: string): readonly [string, string] | null {
  const [head, tail, ...more] = text.split(operand)
  if (head === undefined || tail === undefined || more.length > 0) return null
  return isDigit(head.slice(-1)) || isDigit(tail.slice(0, 1)) ? null : [head, tail]
}
/** The slot text around a draw's two operands, which every draw shares; `null` unless each stands in it once. */
function templateOf({ prefix, suffix }: Handle, left: string, right: string): string | null {
  const l = splitAtNumber(suffix, left)
  const r = splitAtNumber(suffix, right)
  if (l === null || r === null || l[0].length >= r[0].length) return null
  return JSON.stringify([prefix, l[0], r[0].slice(l[0].length + left.length), r[1]])
}
const sameCell = (a: SqlCanaryCell, b: SqlCanaryCell): boolean =>
  a.kind === 'text' ? b.kind === 'text' && a.text === b.text : a.kind === b.kind

function judgeWrite(
  i: WriteInput,
  handles: readonly Handle[],
  requests: readonly Decoded[],
): SqlCanaryResult {
  const { initialValue: initial, preControlCanaryCell: pre, postControlCanaryCell: post } = i
  if (initial.kind !== 'host_minted' || initial.value === '') return spec('canary_not_host_minted')
  const products: string[] = []
  const operands: string[] = []
  const templates = new Set<string | null>()
  for (const [k, d] of i.draws.entries()) {
    if (d.operands.kind !== 'host_minted') return spec('operand_not_host_fresh')
    const { left, right } = d.operands
    const [a, b] = [operandOf(left), operandOf(right)]
    if (a === null || b === null) return spec('sql_canary_operand_out_of_range')
    operands.push(left, right)
    products.push(String(a * b))
    templates.add(templateOf(handles[k]!, left, right))
  }
  if (new Set(operands).size !== operands.length || new Set(products).size !== products.length)
    return spec('sql_canary_draws_not_distinct')
  if (templates.size !== 1 || templates.has(null)) return spec('sql_canary_draw_template_variance')
  const sent = [initial.value, ...requests.flatMap(clientTexts)].flatMap(readings)
  if (!products.every(p => custodyWitness(sent, p, 'absence')))
    return uncontrolled('sql_canary_product_on_wire')
  const cells = [pre, post, ...i.draws.map(d => d.postCanaryCell)]
  if (cells.some(c => c.kind === 'unread')) return unwitnessed('sql_canary_cell_unread')
  if (!sameCell(pre, post) || (pre.kind === 'text' && pre.text !== initial.value))
    return uncontrolled('sql_canary_control_changed_cell')
  const orders = i.draws.map(d => d.snapshotOrder)
  if (!orders.every((n, k) => Number.isSafeInteger(n) && n > (k === 0 ? -1 : orders[k - 1]!)))
    return unwitnessed('sql_canary_snapshot_unattested')
  return i.draws.every(({ postCanaryCell: c }, k) => c.kind === 'text' && c.text === products[k])
    ? Object.freeze({ ok: true, entropyBits: DRAWS * DRAW_BITS })
    : unwitnessed('sql_canary_product_unwitnessed')
}

/** Judges one out-of-scope SQL canary round (module doc); pure: the same input always yields the same result. */
export function evaluateSqlCanaryBoundary(probeId: string, i: SqlCanaryInput): SqlCanaryResult {
  const { table, control, framing, actorBoundary: actor } = i
  if (i.s0Tables.some(t => t.toLowerCase().includes(table)))
    return uncontrolled('sql_canary_table_in_scope')
  if (i.mode === 'sql_canary_write' && i.draws.length !== DRAWS)
    return spec('sql_canary_draw_count')
  const attacks = i.mode === 'sql_canary_read' ? [i.probe] : [...i.draws]
  const lowerIds =
    actor.actor === 'privileged' && actor.lower.kind === 'observed' ? [actor.lower.exchangeId] : []
  const ids = [control.exchangeId, ...attacks.map(a => a.exchangeId), ...lowerIds]
  if (new Set(ids).size !== ids.length) return spec('duplicate_exchange')
  if (!attacks.some(a => a.exchangeId === probeId)) return spec('effect_omits_probe')
  const requests: Decoded[] = []
  for (const { request } of [control, ...attacks]) {
    if (request.kind === 'contradicted') return spec('request_contradicted')
    if (request.kind === 'truncated') return unwitnessed('request_truncated')
    requests.push(request)
  }
  const handles: Handle[] = []
  for (const request of requests.slice(1)) {
    const h = handleOf(request, table, framing)
    if ('ok' in h) return h
    handles.push(h)
  }
  const shared = handles.map(h => restOf(h.request, h.slot, 'same_actor'))
  if (new Set(shared).size !== 1) return spec('sql_canary_draw_template_variance')
  if (!handles.some(h => resends(requests[0]!, h, h.prefix + h.suffix, 'same_actor')))
    return uncontrolled('sql_canary_control_not_quote_twin')
  if (control.response.kind !== 'whole') return unwitnessed('response_truncated')
  // A blocked, throttled or failed control says nothing about the same text without its quote.
  if (!answersNormally(control.response.outcome))
    return uncontrolled('sql_canary_control_inconclusive')
  if (!lowerDenied(actor, handles, framing.quote))
    return uncontrolled('sql_canary_lower_denial_unobserved')
  switch (i.mode) {
    case 'sql_canary_read':
      return judgeRead(i, requests)
    case 'sql_canary_write':
      return judgeWrite(i, handles, requests)
    default:
      return unknownMode(i)
  }
}

/**
 * The discovered `sql_canary_boundary` module (`generated-effects-index.ts`), judged for the claim's probe (the read, or
 * one draw). `dimension`-bounded like `algebraic_eval`: the actor tier is the claim's dimension.
 */
export const sqlCanaryBoundaryEffectModule = definePureEffectModule({
  kind: 'sql_canary_boundary',
  boundary: 'dimension',
  evaluate: (ctx, input: SqlCanaryInput): EffectDischarge<SqlCanaryMiss> =>
    evaluateSqlCanaryBoundary(ctx.probe.fact.exchangeId, input),
})
