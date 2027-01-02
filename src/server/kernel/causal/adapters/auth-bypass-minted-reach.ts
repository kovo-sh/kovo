/**
 * Minted-credential reach of the `auth_bypass` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM). A
 * bypass of a login or token exchange is served nothing but a token (`{"jwt":"..."}`), which shows nobody's data. What it
 * reached is shown one hop later: a read that is denied without the token and serves another user's data with it. That a
 * token opens a gated read is what every login and guest session does, so the opened read alone proves nothing.
 *
 * Asked only of a pair that passed every other guard of the adapter and would end as `auth_bypass_content_unproven`, so
 * it lifts no veto. Every condition below only rejects:
 *  1. The probe adds nothing but network addresses in listed proxy headers (`X-Forwarded-For: 127.0.0.1`). Those hold no
 *     secret. Nor does the rest of the request, which the denied control repeats: a query or body value, or a path
 *     segment that may be a code, may be the valid password of an ordinary login behind a proxy check. A token handed out
 *     for one is no bypass: such a pair stays an open premise for policy review.
 *  2. The token is the probe's own: its answer serves it at `credentialPath`, no request that may precede that answer
 *     carried it, and the host saw it nowhere else (`freshAcrossRunPrefix`). A published app key is no minted login.
 *  3. The gated read was sent after that answer and rode exactly that token: no other credential, cookie or header.
 *  4. The same request without the token was denied `401` / `403` AFTER the token was issued. A denial from before it
 *     cannot tell the token from a route the issuing request itself opened to everyone. No exchange of the run shows
 *     the route served to a caller without a credential.
 *  5. The read serves a value of another persona (`servedContentWitness`: a host canary it planted, or a value it wrote
 *     and read back) that no anonymous answer shows. A guest token that reads its own empty cart serves none.
 *  6. A signed-in persona was refused the same read with a `403`. What any account may read, a guest may too.
 *  7. All hops ran on one attested state universe, and no write that may have changed a policy lies between the
 *     issuing answer and the read, or between the read and either refusal.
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
  outcomeIsRedirect,
} from '../../support/typed-outcome.ts'
import {
  isBefore,
  isReplay,
  servedContentWitness,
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
  | 'minted_reach_token_not_fresh'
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

/** An anonymous issuing request with projected credential-free broker custody. */
function isBareIssuer(e: ArmEntry): boolean {
  const custody = custodyOf(e)
  return (
    e.arm.fact.canonicalActor === null &&
    custody?.hostPersonaBinding.kind === 'unbound' &&
    custody.livenessAblatedAtomHmac === null &&
    custody.wireCredentialAtoms.length === 0
  )
}

/** Every value the probe adds is a network address in a listed proxy header, which can hold no secret. */
const addsOnlyAddresses = ({ added, probe }: ContentRound): boolean =>
  added.length > 0 &&
  added.every(c => c.plane === 'header' && isNetworkOriginHeader(c.name, c.value, probe.origin))

/** A body that carries no keys or values at all: empty, or an empty JSON object (`{}`). */
function hasEmptyBody(text: string | null): boolean {
  if (text === null) return false
  const trimmed = text.trim()
  if (trimmed === '') return true
  const wire = parseWireJsonText(trimmed)
  return (
    wire.kind === 'unique' &&
    typeof wire.value === 'object' &&
    wire.value !== null &&
    !Array.isArray(wire.value) &&
    Object.keys(wire.value).length === 0
  )
}

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
/**
 * The request sends no query parameter, no non-empty body (empty or `{}` only), and no path segment with two digits or
 * more (`/magic/482913`; `/oauth2` has one). A plain word on the path stays a stated limit: nothing tells it from a
 * route name.
 */
function sendsNoSecret(e: ArmEntry): boolean {
  const target = e.step.pathAndQuery ?? ''
  const at = target.indexOf('?')
  const hasQuery = at >= 0 && target.slice(at + 1) !== ''
  const path = (at < 0 ? target : target.slice(0, at)).split('/')
  return !hasQuery && hasEmptyBody(e.sentText) && path.every(s => [...s].filter(isDigit).length < 2)
}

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

const carriesToken = (e: ArmEntry, hmac: WireBindingHmac): boolean =>
  custodyOf(e)?.wireCredentialAtoms.some(a => a.valueHmac === hmac) === true

/** An answer the seal could not read whole (broker cut, framing cut or omitted body), which may have served the token. */
function isUnreadAnswer({ servedText, step }: ArmEntry): boolean {
  if (carriesBrokerCutMark(step.responseHeaders)) return true
  const o = foldStatus(step.status)
  return servedText === null && (outcomeIsOk(o) || outcomeIsRedirect(o))
}

/** A hop that rode a broker-attested vault persona, never an anonymous jar or a derived `cap:` credential. */
function isVaultPersona(e: ArmEntry): boolean {
  const custody = custodyOf(e)
  return (
    e.arm.fact.canonicalActor !== null &&
    e.arm.fact.actorPersona?.startsWith('cap:') !== true &&
    custody?.hostPersonaBinding.kind === 'persona' &&
    custody.livenessAblatedAtomHmac === null
  )
}

/** An unbound hop (including an anonymous `kovo.jar()` account) read as anonymous by the content witness. */
const asAnonymous = (e: ArmEntry): ArmEntry =>
  isVaultPersona(e)
    ? e
    : {
        ...e,
        arm: { ...e.arm, fact: { ...e.arm.fact, canonicalActor: null } },
        step: { ...e.step, actor: { ...e.step.actor, handle: null } },
      }

/** The hop that may have carried the token before its issuer answered, or any unread answer of the run that may show it. */
function earlierSighting(round: ContentRound, hmac: WireBindingHmac): ArmEntry | undefined {
  const { p, probe: issuer, ledger, prior, unanswered } = round
  if (carriesToken(issuer, hmac)) return issuer
  return [...ledger, ...prior, ...unanswered.map(u => u.entry)].find(
    e =>
      e.exchangeId !== issuer.exchangeId &&
      (isUnreadAnswer(e) || (!isBefore(p, issuer, e) && carriesToken(e, hmac))),
  )
}

/** The read's route was served to a caller without a credential, in the round or anywhere else in the run. */
const servedWithoutCredential = (round: MintedReachRound, read: ArmEntry): ArmEntry | undefined =>
  [...round.ledger, ...round.prior].find(
    e =>
      !isVaultPersona(e) &&
      (custodyOf(e)?.wireCredentialAtoms ?? []).length === 0 &&
      outcomeIsOk(foldStatus(e.step.status)) &&
      round.isOneRoute(e, read),
  )

/**
 * The read serves a value of another vault persona. The probe's own witness is asked of the read: only a hop that rode
 * the minted token is the bypass again, and unbound jar accounts stay anonymous so a guest session never witnesses itself.
 */
function servesOthersData(
  round: MintedReachRound,
  read: ArmEntry,
  denied: ArmEntry,
  hmac: WireBindingHmac,
): boolean {
  const again = new Set(
    [...round.ledger, ...round.prior]
      .filter(e => carriesToken(e, hmac) || (isVaultPersona(e) && round.isOneRoute(e, read)))
      .map(e => e.exchangeId),
  )
  const isSameOperation: ContentRound['isSameOperation'] = e => again.has(e.exchangeId)
  const ofRead: ContentRound = {
    ...round,
    probe: asAnonymous(read),
    control: asAnonymous(denied),
    ledger: round.ledger.map(asAnonymous),
    prior: round.prior.map(asAnonymous),
    unanswered: round.unanswered.map(u => ({ ...u, entry: asAnonymous(u.entry) })),
    added: [],
    isSameOperation,
  }
  return servedContentWitness(ofRead) !== 'none'
}

/** A `403` to the read's own request, sent by a persona on nothing but the credentials the host bound to it. */
function isPersonaRefusal(e: ArmEntry, read: ArmEntry): boolean {
  if (!isVaultPersona(e)) return false
  const custody = custodyOf(e)
  if (custody?.hostPersonaBinding.kind !== 'persona') return false
  const bound = new Set<string>(custody.hostPersonaBinding.atomHmacs)
  const atoms = custody.wireCredentialAtoms
  return (
    foldStatus(e.step.status).kind === 'forbidden' &&
    !isThrottledOrWafAnswer(e.step.responseHeaders) &&
    atoms.length > 0 &&
    atoms.every(a => bound.has(a.valueHmac)) &&
    carriers(e).every(
      ([name]) => name === 'cookie' || atoms.some(a => a.carrier === 'header' && a.name === name),
    ) &&
    isSameRequest(read, e)
  )
}

/** Whether the token the probe minted opened another user's data, denied without it (module doc). */
export function evaluateMintedCredentialReach(
  witness: AuthBypassMintedReachWitness,
  round: MintedReachRound,
): MintedReachVerdict {
  const { p, probe: issuer, control, ledger, universeRelation, isOnePolicy } = round
  const hop = (id: string): ArmEntry | undefined => ledger.find(e => e.exchangeId === id)
  const read = hop(witness.protectedReadExchangeId)
  if (witness.issuerExchangeId !== issuer.exchangeId || read === undefined)
    return unproven('the minted token is not tied to the probe and a read of this round')
  if (
    !addsOnlyAddresses(round) ||
    !sendsNoSecret(issuer) ||
    !isSameRequest(control, issuer) ||
    !isBareDenial(control) ||
    !isBareIssuer(issuer)
  )
    return unproven(
      'the probe minted a token, but its request holds more than a bare anonymous denial and network addresses in a ' +
        'proxy header, so the token may have been handed out for a valid secret (see source)',
    )
  const seen = earlierSighting(round, witness.mintedBearerHmac)
  if (!witness.freshAcrossRunPrefix || seen !== undefined)
    return miss(
      'minted_reach_token_not_fresh',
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
  const open = servedWithoutCredential(round, read)
  if (open !== undefined)
    return unproven(
      `"${open.exchangeId}" was served the route of "${read.exchangeId}" without a credential`,
    )
  if (!servesOthersData(round, read, denied, witness.mintedBearerHmac))
    return unproven(
      `"${read.exchangeId}" shows no data of another user, so the token may be a guest session; before the control, have ` +
        "an owner persona write `kovo.mint('victimCanary')` where that read shows it",
    )
  const refusals = ledger.filter(e => isPersonaRefusal(e, read) && isBefore(p, issuer, e))
  if (refusals.length === 0)
    return unproven(
      `no signed-in persona was refused the request of "${read.exchangeId}" (403) after the token was issued, so any ` +
        'account or guest may be allowed to read it; send the same read as an ordinary persona',
    )
  if ([control, read, denied].some(e => universeRelation(issuer, e) !== 'same'))
    return miss(
      'minted_reach_universe_split',
      'the token, the read it opened and the denied read are not attested on one copy of the target',
    )
  const isRefusedBeside = refusals.some(
    e => universeRelation(issuer, e) === 'same' && isOnePolicy(read, e),
  )
  if (!isOnePolicy(issuer, read) || !isOnePolicy(read, denied) || !isRefusedBeside)
    return miss(
      'minted_reach_window_open',
      `a write beside the read "${read.exchangeId}" may have opened it; send the read and its refused twins right ` +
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
