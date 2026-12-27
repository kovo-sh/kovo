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
 * answer, and an answered token inside a request. A live-target hop, a hop no dispatch attests and an unreadable request
 * set nothing aside, so the kernel's own run vetoes keep judging them.
 */
import { REDACTION_SENTINEL_RE } from '../../boundary/custody/derived.ts'
import { isOpaqueDerivedTokenValue } from '../../boundary/custody/derived-needle-gate.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import {
  canaryByteForms,
  canaryByteView,
  carriesCanaryBytes,
} from '../../kernel/support/canary-bytes.ts'
import { isHostCsrfScrubDigest } from '../../kernel/support/host-csrf-placeholder.ts'
import { extractRequestAddressSurface } from '../../kernel/support/object-address.ts'
import { foldRequestHeaders } from '../../kernel/support/object-address-planes.ts'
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
  return { values, raw, view: canaryByteView(raw) }
}

export const answered = (f: Fact): string =>
  [f.rawResponseBody ?? '', ...Object.values(f.responseHeaders ?? {})].join('\n')
const handsCredential = (f: Fact): boolean =>
  Object.keys(f.responseHeaders ?? {}).some(h =>
    ['set-cookie', ...CREDENTIAL_HEADERS].includes(h.trim().toLowerCase()),
  )

/** A shorter run (a year, a status, a count) sits inside unrelated ids by chance; the tenancy relay scan's token floor. */
const MIN_TOKEN_CHARS = 6

/** A foreign hop's answer as the round may repeat it. A value the hop sent itself was known before its answer. */
interface Answer {
  readonly f: Fact
  readonly own: Sent | null
  readonly text: string
  /** Every byte form of each opaque token the hop answered and did not send. */
  readonly tokenForms: readonly string[]
}

/** Every byte form of each opaque token of `text` that `known` (a byte view) does not hold in any form. */
export function newTokenForms(text: string, known: string): readonly string[] {
  // @syntactic-regex: lexer RFC 4648 §4 letters and digits — token boundaries only (case kept for the base64 forms)
  const runs = new Set(text.split(/[^A-Za-z0-9]+/))
  return [...runs]
    .filter(t => t.length >= MIN_TOKEN_CHARS && isOpaqueDerivedTokenValue(t))
    .map(canaryByteForms)
    .filter(forms => !forms.some(form => known.includes(form)))
    .flat()
}

function answerOf(f: Fact): Answer {
  const own = sentBy(f)
  const text = answered(f)
  return { f, own, text, tokenForms: newTokenForms(text, own?.view ?? '') }
}

/** `sent` repeats a value of the answer: whole or cut out of it, or composed around one of its tokens. */
const repeats = (sent: Sent, { own, text, tokenForms }: Answer): boolean =>
  [...sent.values].some(v => !own?.values.has(v) && carriesCanaryBytes(text, v)) ||
  tokenForms.some(form => sent.view.includes(form))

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
