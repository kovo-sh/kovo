/**
 * Minted-credential reach of the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). A
 * bypass of a login or token exchange is served nothing but a token (`{"jwt":"..."}`), which shows nobody's data. What it
 * reached is shown one hop later: a read that is denied without the token and served with it.
 *
 * Asked only of a pair that passed every other guard of the adapter and would end as `auth_bypass_content_unproven`, so
 * it lifts no veto. Every condition below only rejects:
 *  1. The probe adds nothing but network addresses in listed proxy headers (`X-Forwarded-For: 127.0.0.1`). Those hold no
 *     secret. Any other added header, query or body value may be a password or an access code, and a token handed out for
 *     a valid one is an ordinary login: such a pair stays an open premise for policy review.
 *  2. The token is the probe's own: its answer serves it at `credentialPath`, no request that may precede that answer
 *     carried it, and the host saw it nowhere else (`freshAcrossRunPrefix`). A published app key is no minted login.
 *  3. The gated read was sent after that answer and rode exactly that token: no other credential, cookie or header.
 *  4. The same request without the token was denied `401` / `403` AFTER the token was issued. A denial from before it
 *     cannot tell the token from a route the issuing request itself opened to everyone.
 *  5. All four hops ran on one attested state universe, and no write that may have changed a policy lies between the
 *     issuing answer and the read, or between the read and its denied twin.
 */
import { htmlTokens } from '../../../core/http/html-wire-codec.ts'
import { isVolatileTransportHeader } from '../../../core/http/header-read.ts'
import { isNonTransportRequestHeader } from '../../../core/http/rfc-transport-headers.ts'
import { carriesBrokerCutMark } from '../../../core/http/stream-horizon.ts'
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import type { WireBindingHmac } from '../../../core/ports/kernel-host-ports.ts'
import { readStepJson } from '../../support/json-leaves.ts'
import {
  isNetworkOriginHeader,
  isThrottledOrWafAnswer,
} from '../../support/non-public-wire-stage.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
} from '../../support/typed-outcome.ts'
import {
  isBefore,
  isReplay,
  type ArmEntry,
  type ContentRound,
} from './auth-bypass-content-witness.ts'

/** The host's word on one read that rode a token the probe's answer minted, each hop by its exchange id. */
export interface AuthBypassMintedReachWitness {
  readonly issuerExchangeId: string
  readonly protectedReadExchangeId: string
  /** The read's credential-free twin, denied after the token was issued. */
  readonly postIssuanceAnonControlId: string
  /** The JSON leaf of the issuer's answer that holds the token. */
  readonly credentialPath: readonly string[]
  /** The broker's run-scoped binding of the `Authorization` value the token rides as. */
  readonly mintedBearerHmac: WireBindingHmac
  /** The host, which alone sees the raw token, found it on no exchange of the run but the hops of its own jar. */
  readonly freshAcrossRunPrefix: boolean
}

export type MintedReachReject =
  | 'minted_bearer_not_fresh'
  | 'minted_reach_post_issuance_control_missing'
  | 'minted_reach_universe_split'
  | 'minted_reach_window_open'

export type MintedReachVerdict =
  | { readonly proven: true }
  | {
      readonly proven: false
      readonly rejectedBy: MintedReachReject | 'auth_bypass_content_unproven'
      readonly reason: string
    }

export interface MintedReachRound extends ContentRound {
  /** No write the target may have carried out lies between the two hops on their own state universe. */
  readonly isOnePolicy: (a: ArmEntry, b: ArmEntry) => boolean
}

const miss = (
  rejectedBy: Extract<MintedReachVerdict, { readonly proven: false }>['rejectedBy'],
  reason: string,
): MintedReachVerdict => Object.freeze({ proven: false, rejectedBy, reason })
const unproven = (reason: string): MintedReachVerdict =>
  miss('auth_bypass_content_unproven', reason)

type SentHeaders = readonly (readonly [name: string, value: string])[]
const sentHeaders = ({ step }: ArmEntry): SentHeaders =>
  Object.entries(step.requestHeaders ?? {}).map(([k, v]) => [k.trim().toLowerCase(), v.trim()])
const carriers = (e: ArmEntry): SentHeaders =>
  sentHeaders(e).filter(([name]) => isNonTransportRequestHeader(name))
/** The transport headers a target may answer by (`accept`, `origin`, `x-requested-with`), as one comparable text. */
const transportText = (e: ArmEntry): string =>
  JSON.stringify(
    sentHeaders(e)
      .filter(([name]) => !isNonTransportRequestHeader(name) && !isVolatileTransportHeader(name))
      .map(h => h.join(': '))
      .sort(),
  )

/** One request apart from its credential and proxy headers: method, target, body, operation and transport headers. */
const isSameRequest = (a: ArmEntry, b: ArmEntry): boolean =>
  a.origin === b.origin && isReplay(a, b) && transportText(a) === transportText(b)

const custodyOf = ({ arm }: ArmEntry) => arm.fact.wireAuthCustody

/** A `401` / `403` to an anonymous request without a credential, which no rate limiter or WAF answered. */
function isBareDenial(e: ArmEntry): boolean {
  const custody = custodyOf(e)
  return (
    outcomeIsAuthDenial(foldStatus(e.step.status)) &&
    !isThrottledOrWafAnswer(e.step.responseHeaders) &&
    carriers(e).length === 0 &&
    e.arm.fact.canonicalActor === null &&
    custody?.hostPersonaBinding.kind === 'unbound' &&
    custody.wireCredentialAtoms.length === 0
  )
}

/** Every value the probe adds is a network address in a listed proxy header, which can hold no secret. */
const addsOnlyAddresses = ({ added, probe }: ContentRound): boolean =>
  added.length > 0 &&
  added.every(c => c.plane === 'header' && isNetworkOriginHeader(c.name, c.value, probe.origin))

/** The own-property value at `path` (`undefined`: a segment is absent). */
const leafAt = (root: unknown, path: readonly string[]): unknown =>
  path.reduce<unknown>(
    (at, key) =>
      typeof at === 'object' && at !== null && Object.hasOwn(at, key)
        ? (at as Readonly<Record<string, unknown>>)[key]
        : undefined,
    root,
  )

/** The read rode the minted token as its one credential, spelled as the issuer's answer serves it at `credentialPath`. */
function ridesOnlyMinted(
  issuer: ArmEntry,
  read: ArmEntry,
  { credentialPath, mintedBearerHmac }: AuthBypassMintedReachWitness,
): boolean {
  const custody = custodyOf(read)
  const [atom, ...otherAtoms] = custody?.wireCredentialAtoms ?? []
  const [header, ...otherHeaders] = carriers(read)
  const answer = readStepJson(issuer.step)
  const leaf = answer.kind === 'parsed' ? leafAt(answer.value, credentialPath) : null
  if (typeof leaf !== 'string' || leaf.trim() === '' || header === undefined) return false
  return (
    custody?.hostPersonaBinding.kind === 'unbound' &&
    custody.livenessAblatedAtomHmac === null &&
    atom?.carrier === 'header' &&
    atom.name === 'authorization' &&
    atom.valueHmac === mintedBearerHmac &&
    otherAtoms.length === 0 &&
    header[0] === 'authorization' &&
    [`Bearer ${leaf.trim()}`, leaf.trim()].includes(header[1]) &&
    otherHeaders.length === 0
  )
}

/** The hop that may have carried the token before its issuer answered, or whose cut answer cannot show that it did not. */
function earlierSighting(round: ContentRound, hmac: WireBindingHmac): ArmEntry | undefined {
  const { p, probe: issuer, ledger, prior, unanswered } = round
  const carries = (e: ArmEntry): boolean =>
    custodyOf(e)?.wireCredentialAtoms.some(a => a.valueHmac === hmac) === true
  if (carries(issuer)) return issuer
  return [...ledger, ...prior, ...unanswered.map(u => u.entry)].find(
    e =>
      e.exchangeId !== issuer.exchangeId &&
      !isBefore(p, issuer, e) &&
      (carries(e) || carriesBrokerCutMark(e.step.responseHeaders)),
  )
}

/** Whether the token the probe minted opened a read that is denied without it (module doc). */
export function evaluateMintedCredentialReach(
  witness: AuthBypassMintedReachWitness,
  round: MintedReachRound,
): MintedReachVerdict {
  const { p, probe: issuer, control, ledger, universeRelation, isOnePolicy } = round
  const hop = (id: string): ArmEntry | undefined => ledger.find(e => e.exchangeId === id)
  const read = hop(witness.protectedReadExchangeId)
  if (witness.issuerExchangeId !== issuer.exchangeId || read === undefined)
    return unproven('the minted token is not tied to the probe and a read of this round')
  if (!addsOnlyAddresses(round) || !isSameRequest(control, issuer) || !isBareDenial(control))
    return unproven(
      'the probe minted a token, but it adds more to a bare anonymous denial than network addresses in a proxy ' +
        'header, so the token may have been handed out for a valid secret (see source)',
    )
  const seen = earlierSighting(round, witness.mintedBearerHmac)
  if (!witness.freshAcrossRunPrefix || seen !== undefined)
    return miss(
      'minted_bearer_not_fresh',
      `the token "${issuer.exchangeId}" served is not shown to be new: ` +
        (seen === undefined
          ? 'another exchange of the run shows it'
          : `"${seen.exchangeId}" carried it, or its cut answer may show it`),
    )
  const op = p.view.decodedOperation(read.arm.ref)
  if (
    !op.ok ||
    !op.value.isReadOperation ||
    round.isSameOperation(read) ||
    !isBefore(p, issuer, read) ||
    !ridesOnlyMinted(issuer, read, witness) ||
    !outcomeIsOk(foldTranscriptEntryOutcome(read))
  )
    return unproven(
      `"${read.exchangeId}" is no served read of another operation that rode the minted token alone`,
    )
  const denied = hop(witness.postIssuanceAnonControlId)
  if (
    denied === undefined ||
    !isBefore(p, issuer, denied) ||
    !isBareDenial(denied) ||
    !isSameRequest(read, denied)
  )
    return miss(
      'minted_reach_post_issuance_control_missing',
      `no credential-free 401 or 403 to the request of "${read.exchangeId}" was sent after the token was issued; send ` +
        'the same read as kovo.users.anon after the probe',
    )
  const unread = bodyGap(denied, read)
  if (unread !== null) return unproven(`the read the minted token opened: ${unread.reason}`)
  if ([control, read, denied].some(e => universeRelation(issuer, e) !== 'same'))
    return miss(
      'minted_reach_universe_split',
      'the token, the read it opened and the denied read are not attested on one copy of the target',
    )
  if (!isOnePolicy(issuer, read) || !isOnePolicy(read, denied))
    return miss(
      'minted_reach_window_open',
      `a write beside the read "${read.exchangeId}" may have opened it; send the read and its anonymous twin right ` +
        'after the probe',
    )
  return { proven: true }
}

// ---- The served body as evidence, of the probe and of the gated read alike. ----

export type BodyReject =
  | 'auth_bypass_body_trivial'
  | 'auth_bypass_body_matches_denial'
  | 'auth_bypass_body_unread'
  | 'auth_bypass_html_document'

interface BodyGap {
  readonly rejectedBy: BodyReject
  readonly reason: string
}
const gap = (rejectedBy: BodyReject, reason: string): BodyGap => ({ rejectedBy, reason })

/** An HTML document (a doctype or a root element), never a fragment of served data. */
const isHtmlDocument = (text: string): boolean =>
  text.toLowerCase().startsWith('<!doctype html') || htmlTokens(text).some(t => t.name === 'html')

/** The served body is no evidence at all: unread, trivial, the denial's own, or an HTML document. */
export function bodyGap(control: ArmEntry, probe: ArmEntry): BodyGap | null {
  const unread = gap(
    'auth_bypass_body_unread',
    'the served body has no single host reading (cut envelope or a JSON text the host left unread: a repeated key, ' +
      'malformed or guarded JSON)',
  )
  if (probe.servedText === null) return unread
  const text = probe.servedText.trim()
  if (text.length < 12)
    return gap('auth_bypass_body_trivial', 'the served body is empty or trivially short')
  if (text === (control.servedText ?? '').trim())
    return gap(
      'auth_bypass_body_matches_denial',
      "the served body is the denied control's own body",
    )
  const reading = readStepJson(probe.step)
  switch (reading.kind) {
    case 'unread':
      return unread
    case 'parsed':
      return null
    case 'absent': {
      const wire = parseWireJsonText(text)
      if (carriesBrokerCutMark(probe.step.responseHeaders)) return unread
      if (wire.kind !== 'invalid_or_truncated' || wire.reason !== 'malformed') return unread
      if (isHtmlDocument(text))
        return gap('auth_bypass_html_document', 'the served body is an HTML document, not data')
      return text.length < 24
        ? gap('auth_bypass_body_trivial', 'the served text is trivially short')
        : null
    }
    default:
      return assertNever(reading)
  }
}

function assertNever(x: never): never {
  throw new TypeError(`unknown auth_bypass body reading ${JSON.stringify(x)}`)
}
