/**
 * The prior run a DB bracket is judged beside when its round ran on lab forks (`layer: verify`, pure over host facts).
 * Every fork is a copy of the frozen start state, so what another round did on its own fork cannot have changed the rows
 * this bracket read. The rule is the tenancy kernel's (`kernel/support/tenancy-foreign-fork.ts`): state stays on its
 * fork, a value travels. A hop on a foreign fork is set aside only when it handed out no credential and nothing it
 * answered reaches a request of the round, directly or through other foreign hops. A credential the script
 * set itself may be such a value (a token one fork minted, presented on another), and the fact log keeps it redacted, so
 * a request carrying one is unreadable. So is any other text the log masked (`?[redacted]`, an `apikey` header): the value
 * under the mask may be the one that travelled, and a foreign answer with a masked value keeps its hop. A value also
 * travels inside a longer one (`v1.<link>`, a base64 pair), so the comparison runs both ways: a sent value inside an
 * answer, and an answered token inside a request. No token shape excuses a value: a letters-only code reads like a word, so
 * any answered run inside a value the request presents keeps its hop, a JSON object key's too (`{"codes":{"<code>":true}}`).
 * Only where the request itself uses a wordy key as the name of a JSON member (`{"published":true}` answered and sent) is
 * it the app's schema, and `true`, `false` and `null` are grammar everywhere. An answer the host did not read whole (cut,
 * binary, a repeated key) may hide the value, so it keeps its hop too.
 * A live-target hop, a hop no dispatch attests and an unreadable request
 * set nothing aside, so the kernel's own run vetoes keep judging them.
 */
import { REDACTION_SENTINEL_RE } from '../../boundary/custody/derived.ts'
import { isOpaqueDerivedTokenValue } from '../../boundary/custody/derived-needle-gate.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { decodeRecordedBody } from '../../core/http/body-observation.ts'
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  assessEnvelopeCompleteness,
  contentBody,
  frameResponseWireBody,
} from '../../kernel/evidence-view/wire-completeness.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import {
  canaryByteForms,
  canaryByteView,
  carriesCanaryBytes,
} from '../../kernel/support/canary-bytes.ts'
import { isHostCsrfScrubDigest } from '../../kernel/support/host-csrf-placeholder.ts'
import { extractRequestAddressSurface } from '../../kernel/support/object-address.ts'
import { foldRequestHeaders, type AddressSlot } from '../../kernel/support/object-address-planes.ts'
import { credentialHeaderEntries } from '../../kernel/support/request-credentials.ts'
import { onForeignFork } from '../../kernel/support/tenancy-foreign-fork.ts'
import { isFactResponseBinary } from '../fact-response-custody.ts'
import { attestedAuthHeadersOf } from './prove-prior-run-custody.ts'
import { universeStampOf } from './prove-prior-run-grants.ts'

/** Live counter (delta = hops): prior-run hops on foreign forks a DB bracket was not judged beside. */
export const DB_FOREIGN_FORK_SET_ASIDE = 'coding_prove.db_bracket.foreign_fork_set_aside'

export type Fact = Readonly<HostExchangeFact>

/** The log masked a value in `text`. An anti-forgery token the broker scrubbed is its own material, never a handed value. */
function hidesValue(text: string): boolean {
  let rest = text
  // @syntactic-regex: redaction `REDACTION_SENTINEL_RE` — the host's own scrub sentinel, never target text
  for (let m = REDACTION_SENTINEL_RE.exec(rest); m; m = REDACTION_SENTINEL_RE.exec(rest)) {
    if (!isHostCsrfScrubDigest(m[0])) return true
    rest = rest.slice(m.index + m[0].length)
  }
  return false
}

/**
 * `f` carried a credential, or a header value the log masked, that neither the persona vault nor the
 * broker's cookie jar and anti-forgery binder supplied. A jar cookie needs no reading here: the hop that set it handed out
 * a credential, so it is kept already ({@link handsCredential}).
 */
function carriesScriptCredential(f: Fact, attestedAuthHeaders: readonly string[]): boolean {
  const wire = f.wireCredentialProvenance
  const hostCookies = new Set([...(wire?.vaultCookieNames ?? []), ...(wire?.jarCookieNames ?? [])])
  if (wire?.cookieNames.some(name => !hostCookies.has(name))) return true
  const vaultHeaders = new Set(wire?.vaultHeaderNames)
  const requestHeaders = f.requestHeaders ?? {}
  const masked = Object.entries(requestHeaders).filter(([, value]) => hidesValue(value))
  const plane = { requestHeaders, attestedAuthHeaders }
  return [...credentialHeaderEntries(plane), ...masked].some(([header]) => {
    const name = header.trim().toLowerCase()
    return name !== 'cookie' && !vaultHeaders.has(name) && name !== f.csrfWireBinding?.headerName
  })
}

/** What one readable request sent, host-supplied credentials aside. */
export interface Sent {
  /** Every whole slot value; a JSON `true`, `false`, `null`, `{}` or `[]` is grammar, never a value. */
  readonly values: ReadonlySet<string>
  /** Every raw plane as sent, the headers no address slot reads (a request id) included. */
  readonly raw: string
  /** The byte view of every raw plane, object and query keys included. */
  readonly view: string
  /** The byte view of the values alone: a name that labels one is the app's schema, never a value. */
  readonly presented: string
  /** `presented` less the names of JSON members over no value (`{"published":true}`), which an answered key also spells. */
  readonly valued: string
}

/** What one slot presents. A name over no value of its own (`?<code>`, `{"<code>":true}`) is itself presented. */
function presentedIn({ carrier, exact, valueType }: AddressSlot): readonly string[] {
  if (exact !== '' && valueType !== 'json_literal') return [exact]
  if (carrier.plane === 'body_json') return [carrier.slotPath]
  return carrier.plane === 'query' || carrier.plane === 'form' ? [carrier.foldedKey] : [exact]
}

/** What `f` sent (`null`: a plane the host cannot read). */
export function sentBy(f: Fact): Sent | null {
  const attestedAuthHeaders = attestedAuthHeadersOf(f) ?? []
  if (carriesScriptCredential(f, attestedAuthHeaders) || hidesValue(f.pathAndQuery)) return null
  const surface = extractRequestAddressSurface({
    method: f.method,
    target: f.pathAndQuery,
    headers: foldRequestHeaders(f.requestHeaders),
    attestedAuthHeaders,
    body: f.rawRequestBody,
  })
  if (surface.kind === 'undecidable') return null
  const values = new Set(
    surface.slots.flatMap(s => (s.exact === '' || s.valueType === 'json_literal' ? [] : [s.exact])),
  )
  if (surface.slots.some(s => s.carrier.plane !== 'header' && hidesValue(s.exact))) return null
  const raw = [...surface.rawPlanes, ...Object.values(f.requestHeaders ?? {})].join('\n')
  // No address slot reads these headers; the client stack's own say nothing the hop that answered did not send too.
  const unslotted = Object.entries(f.requestHeaders ?? {}).flatMap(([name, value]) =>
    isVolatileTransportHeader(name.trim().toLowerCase()) ? [value] : [],
  )
  const viewOf = (slots: readonly AddressSlot[]): string =>
    canaryByteView([...slots.flatMap(presentedIn), ...unslotted].join('\n'))
  const presented = viewOf(surface.slots)
  const valued = viewOf(
    surface.slots.filter(
      s => s.carrier.plane !== 'body_json' || (s.exact !== '' && s.valueType !== 'json_literal'),
    ),
  )
  return { values, raw, view: canaryByteView(raw), presented, valued }
}

export const answered = (f: Fact): string =>
  [f.rawResponseBody ?? '', ...Object.values(f.responseHeaders ?? {})].join('\n')
const handsCredential = (f: Fact): boolean =>
  Object.keys(f.responseHeaders ?? {}).some(h =>
    ['set-cookie', ...CREDENTIAL_HEADERS].includes(h.trim().toLowerCase()),
  )

/** Whether the host's own framing reads `f`'s answer as cut: a length it disagrees with, an interim status, a blind `304`. */
function framedAsCut(f: Fact, status: number): boolean {
  const frame = {
    ...{ method: f.method.toUpperCase(), status, target: f.pathAndQuery },
    requestHeaders: f.requestHeaders === null ? null : Object.entries(f.requestHeaders),
    responseHeaders: Object.entries(f.responseHeaders),
  }
  const framed = frameResponseWireBody(f.rawResponseBody, undefined, frame, false)
  return assessEnvelopeCompleteness(contentBody(framed)).kind === 'truncated'
}

/** `f`'s recorded answer may miss a value the target sent: masked, cut, binary, lossy or ambiguous. */
export function losesValue(f: Fact): boolean {
  // No recorded status: the host cannot tell what its answer was.
  if (f.status === null) return true
  const body = f.rawResponseBody ?? ''
  return (
    hidesValue(answered(f)) ||
    carriesBrokerCutMark(f.responseHeaders) ||
    framedAsCut(f, f.status) ||
    isFactResponseBinary(f) ||
    decodeRecordedBody(body).kind !== 'text' ||
    body.includes('\ufffd') ||
    parseWireJsonText(body).kind === 'duplicate_key'
  )
}
/** No reading of `f`'s answer shows all it handed over: it hands out a credential, or the host lost part of it. */
const isUnreadableAnswer = (f: Fact): boolean => handsCredential(f) || losesValue(f)

/** A shorter opaque run sits inside unrelated names and ids by chance; the tenancy relay scan's token floor. */
const MIN_TOKEN_CHARS = 6
/** Below this a run's base64 core is under four characters, which any random value holds by chance. */
const MIN_RUN_CHARS = 4
/** Every host draw and planted marker is spelled under this public name, on every fork: it hands nothing over. */
const HOST_DRAW_NAME = 'kovo'

/** The views of a request an answered run counts in. */
const COUNTS_IN = {
  /** Its shape alone sets it apart from a word: wherever the request holds it, names included. */
  opaque: ['view', 'presented'],
  /** A run of an answered value: wherever the request presents a value. */
  value: ['presented'],
  /** A run of an answered JSON key, which may be a code or the app's schema: only where the request sends a value. */
  key: ['valued'],
} as const satisfies Record<string, readonly (keyof Sent)[]>

/** One run of an answer, in every byte form. */
interface AnsweredToken {
  readonly forms: readonly string[]
  readonly kind: keyof typeof COUNTS_IN
}

/** A foreign hop's answer as the round may repeat it. A value the hop sent itself was known before its answer. */
interface Answer {
  readonly f: Fact
  readonly own: Sent | null
  readonly valueText: string
  /** The JSON object keys it answered and did not send as a whole run, lower-cased: only a whole sent value repeats one. */
  readonly keys: ReadonlySet<string>
  /** What the hop answered and did not send. */
  readonly tokens: readonly AnsweredToken[]
}

/** What an answered text says, its JSON grammar aside. */
interface AnswerSurface {
  /** Every string and number it holds, one a line; a text that is no JSON, whole. */
  readonly valueText: string
  /** Every JSON object key: the app's schema, or an id or a code used as one. */
  readonly keys: ReadonlySet<string>
}

const isOpaqueToken = (t: string): boolean =>
  t.length >= MIN_TOKEN_CHARS && isOpaqueDerivedTokenValue(t)

function surfaceOf(text: string): AnswerSurface {
  const wire = parseWireJsonText(text)
  if (wire.kind !== 'unique') return { valueText: text, keys: new Set() }
  const values: string[] = []
  const keys = new Set<string>()
  const open: unknown[] = [spelledJsonReading(wire)]
  for (const node of open) {
    if (typeof node === 'string') {
      const leaf = readSpelledLeaf(node)
      if (leaf === null) continue
      values.push(leaf.spelling)
      // A client may send a number back as the double it read (`1e3` as `1000`), so it counts in both spellings.
      if (leaf.valueType === 'json_number') values.push(JSON.stringify(Number(leaf.spelling)))
    } else if (Array.isArray(node)) for (const item of node) open.push(item)
    else if (typeof node === 'object' && node !== null)
      for (const [key, value] of Object.entries(node)) {
        keys.add(key)
        open.push(value)
      }
  }
  return { valueText: values.join('\n'), keys }
}

/**
 * The runs of `text`: letters and digits, and whole codes grouped by `-`, `.`, `_` or `~`. A backslash is read both as an
 * escape of raw text and, doubled, as itself, which is what it is in a decoded value.
 */
function runsOf(text: string): ReadonlySet<string> {
  return new Set(
    [text, text.replaceAll('\\', '\\\\')].flatMap(t => [
      // @syntactic-regex: lexer RFC 4648 §4 letters and digits, RFC 8259 §7 escapes — token boundaries only
      ...t.split(/(?:\\u[0-9A-Fa-f]{4}|\\.|[^A-Za-z0-9])+/),
      // @syntactic-regex: lexer RFC 3986 §2.3 unreserved characters, RFC 8259 §7 escapes — token boundaries only
      ...t.split(/(?:\\u[0-9A-Fa-f]{4}|\\.|[^A-Za-z0-9._~-])+/),
    ]),
  )
}

/** A 20th / 21st century year stands in every `Date`: enumerable, so presenting it proves no handover (as in the kernel). */
const isYear = (t: string): boolean =>
  t.length === 4 && (t.startsWith('19') || t.startsWith('20')) && Number.isInteger(Number(t))

/** The tokens of a surface that `known` (a byte view) holds in no form: the very test {@link composedAround} makes. */
function tokensOf({ valueText, keys }: AnswerSurface, known: string): AnsweredToken[] {
  const valueRuns = runsOf(valueText)
  return [...new Set([...valueRuns, ...[...keys].flatMap(key => [key, ...runsOf(key)])])]
    .filter(t => t.length >= MIN_RUN_CHARS && !isYear(t) && t.toLowerCase() !== HOST_DRAW_NAME)
    .map((t): AnsweredToken => {
      const kind = isOpaqueToken(t) ? 'opaque' : valueRuns.has(t) ? 'value' : 'key'
      return { forms: canaryByteForms(t), kind }
    })
    .filter(({ forms }) => !forms.some(form => known.includes(form)))
}

/** What `text` says that `known` (a byte view) does not hold. */
export const newTokens = (text: string, known: string): readonly AnsweredToken[] =>
  tokensOf(surfaceOf(text), known)

/** `sent` holds one of `tokens`, alone or inside a longer value. */
export const composedAround = (
  sent: Pick<Sent, 'view' | 'presented' | 'valued'>,
  tokens: readonly AnsweredToken[],
): boolean =>
  tokens.some(({ forms, kind }) =>
    COUNTS_IN[kind].some(plane => forms.some(form => sent[plane].includes(form))),
  )

function answerOf(f: Fact): Answer {
  const own = sentBy(f)
  const body = surfaceOf(f.rawResponseBody ?? '')
  const valueText = [body.valueText, ...Object.values(f.responseHeaders)].join('\n')
  const known = own?.view ?? ''
  const tokens = tokensOf({ ...body, valueText }, known)
  const knownRuns = runsOf(known)
  const keys = new Set([...body.keys].map(k => k.toLowerCase()).filter(k => !knownRuns.has(k)))
  return { f, own, valueText, keys, tokens }
}

/**
 * `sent` repeats a value of the answer: whole or cut out of it, equal to a whole key of it (a code too short for a token
 * included), or composed around one of its tokens. A field name `sent` uses is no value, so it repeats no key.
 */
const repeats = (sent: Sent, { own, valueText, keys, tokens }: Answer): boolean =>
  [...sent.values].some(
    v => !own?.values.has(v) && (keys.has(v.toLowerCase()) || carriesCanaryBytes(valueText, v)),
  ) || composedAround(sent, tokens)

/** The foreign hops whose answer may have reached the round. */
function reaching(foreign: readonly Fact[], round: readonly Fact[]): ReadonlySet<Fact> {
  const kept = new Set<Fact>(foreign.filter(isUnreadableAnswer))
  const answers = foreign.filter(f => !kept.has(f)).map(answerOf)
  // A `Set` iterates members added while it is walked, so a relay through several foreign hops is followed whole.
  const sources = new Set<Fact>([...round, ...kept])
  for (const later of sources) {
    const sent = sentBy(later)
    for (const answer of answers) {
      if (kept.has(answer.f) || (sent !== null && !repeats(sent, answer))) continue
      kept.add(answer.f)
      sources.add(answer.f)
    }
  }
  return kept
}

/** `prior` without the foreign-fork hops that cannot have touched `round` (ids of the round's own exchanges). */
export function forkNativePriorRun(
  factLog: HostFactLog,
  round: readonly string[],
  prior: readonly RawFactExchangeInput[],
  onCounter: ((name: string, delta?: number) => void) | undefined,
): readonly RawFactExchangeInput[] {
  const factsOf = (ids: readonly string[]): readonly Fact[] =>
    ids.flatMap(id => factLog.getExchange(id) ?? [])
  const roundFacts = factsOf(round)
  if (roundFacts.length !== round.length) return prior
  const stamped = (f: Fact) => ({
    ...{ exchangeId: f.exchangeId, origin: f.origin, method: f.method, path: f.pathAndQuery },
    ...{ status: f.status ?? 0, actorPersona: f.actor, actorTenant: f.actorTenant },
    ...universeStampOf(factLog, f),
  })
  const at = roundFacts.map(stamped)
  const foreign = factsOf(prior.map(p => p.exchangeId)).filter(f => onForeignFork(stamped(f), at))
  const kept = reaching(foreign, roundFacts)
  const aside = new Set(foreign.filter(f => !kept.has(f)).map(f => f.exchangeId))
  if (aside.size > 0) onCounter?.(DB_FOREIGN_FORK_SET_ASIDE, aside.size)
  return prior.filter(p => !aside.has(p.exchangeId))
}
