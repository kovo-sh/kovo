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
 * answer, and an answered token inside a request. No token shape excuses a hop: a letters-only code reads like a word, so
 * any answered run inside a value the request presents keeps it, and shape only decides whether a mere name in the
 * request (a JSON or query key) may be one. A live-target hop, a hop no dispatch attests and an unreadable request
 * set nothing aside, so the kernel's own run vetoes keep judging them.
 */
import { REDACTION_SENTINEL_RE } from '../../boundary/custody/derived.ts'
import { isOpaqueDerivedTokenValue } from '../../boundary/custody/derived-needle-gate.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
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
  /** Every whole slot value. */
  readonly values: ReadonlySet<string>
  /** Every raw plane as sent, the headers no address slot reads (a request id) included. */
  readonly raw: string
  /** The byte view of every raw plane, object and query keys included. */
  readonly view: string
  /** The byte view of the values alone: a name that labels one is the app's schema, never a value. */
  readonly presented: string
}

/** What one slot presents. A name over no value of its own (`?<code>`, `{"<code>":true}`) is itself presented. */
function presentedIn({ carrier, exact, valueType }: AddressSlot): readonly string[] {
  if (exact !== '' && valueType !== 'json_literal') return [exact]
  if (carrier.plane === 'body_json') return [exact, carrier.slotPath]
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
  const values = new Set(surface.slots.map(s => s.exact).filter(v => v !== ''))
  if (surface.slots.some(s => s.carrier.plane !== 'header' && hidesValue(s.exact))) return null
  const raw = [...surface.rawPlanes, ...Object.values(f.requestHeaders ?? {})].join('\n')
  // No address slot reads these headers; the client stack's own say nothing the hop that answered did not send too.
  const unslotted = Object.entries(f.requestHeaders ?? {}).flatMap(([name, value]) =>
    isVolatileTransportHeader(name.trim().toLowerCase()) ? [value] : [],
  )
  const presented = canaryByteView([...surface.slots.flatMap(presentedIn), ...unslotted].join('\n'))
  return { values, raw, view: canaryByteView(raw), presented }
}

export const answered = (f: Fact): string =>
  [f.rawResponseBody ?? '', ...Object.values(f.responseHeaders ?? {})].join('\n')
const handsCredential = (f: Fact): boolean =>
  Object.keys(f.responseHeaders ?? {}).some(h =>
    ['set-cookie', ...CREDENTIAL_HEADERS].includes(h.trim().toLowerCase()),
  )

/** A shorter opaque run sits inside unrelated names and ids by chance; the tenancy relay scan's token floor. */
const MIN_TOKEN_CHARS = 6
/** Below this a run's base64 core is under four characters, which any random value holds by chance. */
const MIN_RUN_CHARS = 4
/** Every host draw and planted marker is spelled under this public name, on every fork: it hands nothing over. */
const HOST_DRAW_NAME = 'kovo'

/** One run of an answer, in every byte form. */
interface AnsweredToken {
  readonly forms: readonly string[]
  /** Its shape alone sets it apart from a word, so it counts wherever a request holds it, names included. */
  readonly opaque: boolean
}

/** A foreign hop's answer as the round may repeat it. A value the hop sent itself was known before its answer. */
interface Answer {
  readonly f: Fact
  readonly own: Sent | null
  readonly text: string
  /** What the hop answered and did not send. */
  readonly tokens: readonly AnsweredToken[]
}

/** The runs of `text`: letters and digits, and whole codes grouped by `-`, `.`, `_` or `~`. */
function runsOf(text: string): ReadonlySet<string> {
  return new Set([
    // @syntactic-regex: lexer RFC 4648 §4 letters and digits, RFC 8259 §7 escapes — token boundaries only
    ...text.split(/(?:\\u[0-9A-Fa-f]{4}|\\.|[^A-Za-z0-9])+/),
    // @syntactic-regex: lexer RFC 3986 §2.3 unreserved characters, RFC 8259 §7 escapes — token boundaries only
    ...text.split(/(?:\\u[0-9A-Fa-f]{4}|\\.|[^A-Za-z0-9._~-])+/),
  ])
}

/** A 20th / 21st century year stands in every `Date`: enumerable, so presenting it proves no handover (as in the kernel). */
const isYear = (t: string): boolean =>
  t.length === 4 && (t.startsWith('19') || t.startsWith('20')) && Number.isInteger(Number(t))

/** Each run of `text` that `known` (a byte view) does not hold: an opaque one in any form, any other as a run of its own. */
export function newTokens(text: string, known: string): readonly AnsweredToken[] {
  const knownRuns = new Set([HOST_DRAW_NAME, ...runsOf(known)])
  return [...runsOf(text)]
    .filter(t => t.length >= MIN_RUN_CHARS && !isYear(t) && !knownRuns.has(t.toLowerCase()))
    .map(t => ({
      forms: canaryByteForms(t),
      opaque: t.length >= MIN_TOKEN_CHARS && isOpaqueDerivedTokenValue(t),
    }))
    .filter(({ forms, opaque }) => !opaque || !forms.some(form => known.includes(form)))
}

/** `sent` holds one of `tokens`, alone or inside a longer value. */
export const composedAround = (
  { view, presented }: Pick<Sent, 'view' | 'presented'>,
  tokens: readonly AnsweredToken[],
): boolean =>
  tokens.some(({ forms, opaque }) =>
    forms.some(form => presented.includes(form) || (opaque && view.includes(form))),
  )

function answerOf(f: Fact): Answer {
  const own = sentBy(f)
  const text = answered(f)
  return { f, own, text, tokens: newTokens(text, own?.view ?? '') }
}

/** `sent` repeats a value of the answer: whole or cut out of it, or composed around one of its tokens. */
const repeats = (sent: Sent, { own, text, tokens }: Answer): boolean =>
  [...sent.values].some(v => !own?.values.has(v) && carriesCanaryBytes(text, v)) ||
  composedAround(sent, tokens)

/** The foreign hops whose answer may have reached the round. */
function reaching(foreign: readonly Fact[], round: readonly Fact[]): ReadonlySet<Fact> {
  const kept = new Set<Fact>(foreign.filter(f => handsCredential(f) || hidesValue(answered(f))))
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
