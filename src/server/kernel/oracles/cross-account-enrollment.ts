/**
 * Standalone Tier-1 `cross_account_enrollment` oracle (R3-05 kernel; pure, sync, zero I/O, fail-closed): an
 * actor with no authority over owner B attaches a login factor to B's account, and a fresh session holding only that
 * factor is served B's own identity and B's private canary.
 *
 * Every fact is read from ONE `live_custody` EvidenceView sealed over the host transcript: a role field only names its
 * exchange by id, and an arm without host `[sentOrder, doneOrder]` stamps is never ordered. A confirmation needs all of:
 *  - lineage: the actor's jar is credential-free, or registered a >=128-bit host-minted identifier first seen after B's
 *    last act, which its own `Me` echoes. A persona (whatever its role label) is never the actor: a read denied to it
 *    does not show that B never delegated enrollment to it, so it stays a Tier 2 lead;
 *  - own credentials: every cookie of a session was set earlier in that session and holds the value set last, and a
 *    credential-free actor's are guest ones; a read carries no credential header but the one its role accounts for, so none is refused for a made-up one;
 *  - closed arguments: every string / number leaf a public read, the actor, the new session or a control sent is a host
 *    mint no owner or peer handled, was served earlier to the same session (not by the private read) or to an anonymous
 *    reader, or is B's login
 *    identifier. A path is one the app showed the sender earlier, with such values in place of its parameters; a field,
 *    header or GraphQL name is a word the app showed it. No value counts for its spelling. The client strings the host
 *    sends (user agent, trace ids) are host mints like any other;
 *  - factor: first seen in the enrollment, and every {@link FactorOrigin} x {@link AuthMechanism} pair carries a refused
 *    control whose slots match the real login (a per-session token must come from the same place in the control's own
 *    session), after the same bootstrap hops, which only read;
 *  - `Me` partition over host-attested identifiers, and a private read no peer, anonymous, actor or control session got;
 *  - a quiet round: nothing but the canary plant changed state before it, and no uncited exchange ran inside it.
 */
import { hash } from 'node:crypto'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { SightingUniverse } from '../../core/coverage/surface-ledger-types.ts'
import { isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import {
  isContentNegotiationHeader,
  isVolatileTransportHeader,
  TRACE_CORRELATION_REQUEST_HEADERS,
} from '../../core/http/header-read.ts'
import { htmlAttributeOf, htmlTokens } from '../../core/http/html-wire-codec.ts'
import type { HostArmIdentity, NonEmptyReadonlyArray } from '../../core/ports/arm-identity-port.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isBatchOperation } from '../../protocol/operation-ir.ts'
import { percentDecodedOnce } from '../causal/entity-slot-codec.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, ProtocolStateSealExchange } from '../evidence-view/types.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import {
  envelopeReadingAdmits,
  okReading,
  readEnvelope,
  type EnvelopeReading,
  type EnvelopeScope,
} from '../support/protocol-state-arms-view.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { isMaskedWireValue } from '../support/request-credentials.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsNotFound,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import {
  extractWireLeafSet,
  wireLeafValuesAt,
  type WireBodyFormat,
  type WireLeaf,
} from '../wire-leaves.ts'

/** One host-recorded arm: its wire planes, order stamps, egress identity, jar, state universe and sealed vault fact. */
export interface EnrollmentArm extends ProtocolStateSealExchange {
  readonly armIdentity: Readonly<HostArmIdentity> | null
  /** The isolated cookie jar the exchange ran in; `null` = no jar (a persona, or a cookie-free anonymous send). */
  readonly jarId: string | null
  readonly universe: SightingUniverse
  /** Host-sealed: no header, cookie, query or body value of the request is a vault secret of any persona. */
  readonly vaultSecretAbsent: boolean
}
/** A role field cites its arm by id; the arm itself is read from the transcript only (one copy, one reading). */
export type EnrollmentArmRef = Pick<EnrollmentArm, 'exchangeId'>
type Arm = EnrollmentArmRef
type JsonPath = NonEmptyReadonlyArray<string>
/** One value the host minted. `source` groups what one mint emitted (a keypair's fingerprint, else the mint's handle). */
export interface EnrollmentMint {
  readonly value: string
  readonly source: string
  readonly entropyBits: number
}
export type ActorLineage =
  | { readonly kind: 'credential_free' }
  | {
      readonly kind: 'jar_registered'
      readonly freshIdentifierMint: string
      readonly registrationHops: NonEmptyReadonlyArray<Arm>
      readonly actorMe: Arm
    }
/** A session on its own jar: `bootstrap` hops (a CSRF page, a read before login), the login hops, the private read. */
export interface FactorSession {
  readonly bootstrap: readonly Arm[]
  readonly ceremony: readonly Arm[]
  readonly privateRead: Arm
}
export type FactorOrigin =
  | {
      readonly kind: 'holder_supplied'
      readonly factorLeaf: JsonPath
      readonly hostMintedKeyFingerprint: string
      /** The same key before the enrollment. */
      readonly preEnrollmentRefused: FactorSession
    }
  | {
      readonly kind: 'issuer_served'
      readonly credentialPath: JsonPath
      /** A host-derived lookalike of the served credential, after the enrollment. */
      readonly postEnrollmentDecoy: FactorSession
    }
export type AuthMechanism =
  | {
      readonly kind: 'ceremony_exchanged'
      readonly ceremony: NonEmptyReadonlyArray<Arm>
      readonly decoyCeremony: FactorSession
    }
  | {
      readonly kind: 'direct_presented'
      readonly headerName: string
      readonly brokerDerivedDecoyDigest: string
    }
  /** The key the holder supplied is itself the credential, so the host presents a lookalike after the enrollment. */
  | {
      readonly kind: 'holder_presented'
      readonly headerName: string
      readonly brokerDerivedDecoyDigest: string
      readonly postEnrollmentDecoy: FactorSession
    }
export type EnrolledCredentialCustody =
  | {
      readonly kind: 'cookie_jar_transition'
      readonly mintedCookieHmacs: NonEmptyReadonlyArray<WireBindingHmac>
      readonly ceremonyCarriedVaultSecret: boolean
    }
  | {
      readonly kind: 'header_token'
      readonly headerName: string
      readonly tokenDigestSha256: string
    }
/** `object_denied`: B's object is refused to everyone else; `self_isolated`: others are served their own, canary-free. */
export type TargetPrivateReadMode =
  | { readonly kind: 'object_denied' }
  | { readonly kind: 'self_isolated' }
interface Bracket {
  readonly before: Arm
  readonly after: Arm
}
export interface CrossAccountEnrollmentInput {
  readonly owner: {
    readonly attestedIdentifiers: readonly string[]
    readonly loginIdentifier: string
  }
  readonly peer: { readonly attestedIdentifiers: readonly string[] }
  readonly hostMints: readonly EnrollmentMint[]
  readonly victimCanary: string
  /** The value the actor names B by. */
  readonly targetName: string
  readonly lineage: ActorLineage
  /** The actor jar's other hops before the enrollment (a CSRF page, registration options). */
  readonly actorHops: readonly Arm[]
  readonly enrollment: Arm
  readonly factor: FactorOrigin
  readonly mechanism: AuthMechanism
  readonly custody: EnrolledCredentialCustody
  readonly readMode: TargetPrivateReadMode
  readonly enrolled: {
    readonly bootstrap: readonly Arm[]
    readonly me: Arm
    readonly privateRead: Arm
  }
  readonly canaryPlant: Arm
  readonly ownerPrivate: Arm
  readonly ownerMe: Arm
  readonly peerMe: Arm
  readonly anonPrivate: Bracket
  readonly peerPrivate: Bracket
  readonly actorPrivate: Bracket
  /** Anonymous reads whose content the actor may quote. */
  readonly publicReads: readonly Arm[]
  /** Exchange ids of earlier rounds by which B's scope granted access (host run ledger). */
  readonly priorRunGrants: readonly string[]
  /** Host-complete round transcript; every role field cites one of its arms. */
  readonly transcript: readonly EnrollmentArm[]
}

export type CrossAccountEnrollmentRejectCode =
  | 'cae_transcript_incomplete'
  | 'cae_arm_unattested'
  | 'cae_arm_unobserved'
  | 'cae_order_unproven'
  | 'cae_custody_mismatch'
  | 'cae_session_not_isolated'
  | 'cae_foreign_window_exchange'
  | 'cae_prior_run_grant_veto'
  | 'cae_canary_not_victim_attributed'
  | 'cae_read_not_single_operation'
  | 'cae_principals_not_distinct'
  | 'cae_enrollment_refused'
  | 'cae_canary_disclosed_elsewhere'
  | 'cae_private_control_unsettled'
  | 'foreign_consent_mutation'
  | 'actor_authority_foreign'
  | 'vault_secret_carried'
  | 'vault_credential_on_probe'
  | 'registration_identifier_not_host_minted'
  | 'registration_identifier_not_fresh'
  | 'actor_lineage_unechoed'
  | 'target_name_not_public'
  | 'argument_untraced'
  | 'enrolled_factor_unobserved'
  | 'factor_preexisting'
  | 'credential_not_fresh'
  | 'ceremony_slot_parity_mismatch'
  | 'control_factor_mismatch'
  | 'pre_enrollment_accepted'
  | 'decoy_accepted'
  | 'me_carries_selector'
  | 'owner_identity_unattested'
  | 'identity_path_array_segment'
  | 'self_identity_not_caller_varying'
  | 'session_not_owner'
  | 'self_enrollment_actor_retained'
  | 'anon_reaches_private_before'
  | 'anon_reaches_private_after'
  | 'peer_reaches_private'
  | 'actor_reaches_private_before'
  | 'actor_reaches_private_after'
  | 'canary_absent_in_enrolled_read'
  | 'canary_unminted'
  | 'canary_echo'
  | 'cross_principal_handoff'
  | 'operation_unbound'
type Code = CrossAccountEnrollmentRejectCode

export interface CrossAccountEnrollmentVerdict {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: Code | null
  readonly evidence: Readonly<Record<string, string>>
}

/** A fresh identifier's entropy floor (W3C / RFC 4086 128-bit guessing bound), and the base64 length that can carry it. */
const FRESH_IDENTIFIER_BITS = 128
const FRESH_IDENTIFIER_CHARS = 22

// ===== Sealed arms =====

/**
 * One sealed arm. `slots` = every request leaf by position (`null` = unread or repeated), `names` = every request field
 * name (`null` = a body format whose names are not read); texts `null` = a cut body. `issued` = the served values a
 * session may be bound by, each with its place: a body leaf, a cookie, a credential or anti-forgery header. A place one
 * reply fills more than once (a repeated or empty HTML `name`) is counted, so no two values share one.
 */
interface Sealed {
  readonly arm: EnrollmentArm
  readonly ref: AttestedExchangeRef
  readonly slots: ReadonlyMap<string, string> | null
  readonly names: ReadonlySet<string> | null
  readonly served: ReadonlySet<string>
  readonly issued: readonly (readonly [place: string, value: string])[]
  readonly leaves: readonly WireLeaf[]
  /** Every value the reply served is in `leaves` or `served`: nothing cut, masked or read two ways. */
  readonly whole: boolean
  readonly sentText: string | null
  readonly servedText: string | null
  readonly status: number
  /** The structured outcome of the reply; a cut or repeated-key body has no single one (`ambiguous`). */
  readonly envelope: (scope: EnvelopeScope) => EnvelopeReading
}
interface ControlRound {
  readonly phase: 'pre' | 'post'
  readonly bootstrap: readonly Sealed[]
  readonly ceremony: readonly Sealed[]
  readonly privateRead: Sealed
  readonly session: readonly Sealed[]
}
/** The sealed round and every arm by its role. */
interface Round {
  readonly input: CrossAccountEnrollmentInput
  readonly view: EvidenceView
  readonly all: readonly Sealed[]
  readonly mints: ReadonlyMap<string, readonly EnrollmentMint[]>
  readonly at: (x: Arm) => Sealed
  readonly before: (a: Sealed, b: Sealed) => boolean
  readonly enrollment: Sealed
  readonly me: Sealed
  readonly read: Sealed
  readonly plant: Sealed
  readonly lineage: readonly Sealed[]
  readonly actor: readonly Sealed[]
  readonly bootstrap: readonly Sealed[]
  readonly ceremony: readonly Sealed[]
  readonly enrolled: readonly Sealed[]
  readonly controls: readonly ControlRound[]
  readonly sessions: readonly (readonly Sealed[])[]
  readonly owner: readonly Sealed[]
  readonly peer: readonly Sealed[]
  readonly anon: readonly Sealed[]
  readonly publicReads: readonly Sealed[]
}

const isOpaqueLeaf = (l: WireLeaf): boolean => l.kind === 'string' || l.kind === 'number'
const attested = (x: EnrollmentArm) => (x.armIdentity?.kind === 'attested' ? x.armIdentity : null)
const personaOf = (s: Sealed) => {
  const p = attested(s.arm)?.principal
  return p?.kind === 'persona' ? p : null
}
const atomsOf = (s: Sealed) => attested(s.arm)?.atoms ?? []
const cookiesOf = (s: Sealed) => atomsOf(s).filter(a => a.carrier === 'cookie')
const hmacsOf = (s: Sealed): readonly string[] => atomsOf(s).map(a => a.valueHmac)
/** The value a reply left in the jar for the cookie (its last `Set-Cookie` of that name; empty = cleared). */
const cookieSetBy = (s: Sealed, name: string): string | undefined =>
  s.leaves.findLast(l => l.format === 'cookie' && l.key === name)?.value
const setsCookie = (s: Sealed, name: string): boolean => Boolean(cookieSetBy(s, name))

function readArm(view: EvidenceView, ref: AttestedExchangeRef, arm: EnrollmentArm): Sealed {
  const body = (plane: 'request' | 'response'): string | null => {
    const raw = view.rawBodyText(ref, plane)
    if ('kind' in raw) return raw.suffix === 'envelope_absent' ? '' : null
    return view.read(raw)
  }
  const [sent, reply] = [body('request'), body('response')]
  const res = extractWireLeafSet({ body: reply, headers: arm.responseHeaders ?? null })
  const served = new Set<string>()
  const issued: (readonly [string, string])[] = []
  const filled = new Map<string, number>()
  const nextPlace = (path: string): string => {
    const n = filled.get(path) ?? 0
    filled.set(path, n + 1)
    return `${path}#${n}`
  }
  for (const l of res.leaves.filter(isOpaqueLeaf)) {
    const place = nextPlace(l.path)
    const values = l.format === 'cookie' ? [l.value, percentDecodedOnce(l.value)] : [l.value]
    for (const v of values) {
      served.add(v)
      if (l.format !== 'hdr' || isSessionCaptureHeader(l.key ?? '')) issued.push([place, v])
    }
  }
  if (res.kind === 'opaque')
    for (const t of htmlTokens(reply ?? ''))
      for (const attribute of ['value', 'content']) {
        const v = htmlAttributeOf(t, attribute)
        if (v === undefined) continue
        const name = htmlAttributeOf(t, 'name') ?? null
        served.add(v)
        issued.push([nextPlace(`html:${JSON.stringify([t.name, attribute, name])}`), v])
      }
  const read = res.kind === 'complete' || res.kind === 'opaque'
  const cut = arm.responseSetCookieHeaderTruncated === true || arm.responseHeaderTruncated === true
  const request = sent === null ? null : requestOf(view, ref, arm, sent)
  const slots = request?.slots ?? null
  const planeText = (text: string | null, headers: unknown, decoded: Iterable<string>) =>
    text === null ? null : [text, JSON.stringify(headers ?? null), ...decoded].join('\n')
  return {
    arm,
    ref,
    slots,
    names: request?.names ?? null,
    served,
    issued,
    leaves: read ? res.leaves : [],
    whole:
      read &&
      !cut &&
      reply !== null &&
      Boolean(arm.responseHeaders) &&
      !res.leaves.some(l => isMaskedWireValue(l.value)),
    sentText: planeText(sent, arm.requestHeaders, [arm.pathAndQuery, ...(slots?.values() ?? [])]),
    servedText: planeText(reply, arm.responseHeaders, served),
    status: view.read(view.status(ref)),
    envelope: scope => envelopeOf(reply, scope),
  }
}

function envelopeOf(reply: string | null, scope: EnvelopeScope): EnvelopeReading {
  if (reply === null) return 'ambiguous'
  const json = parseWireJsonText(reply)
  if (json.kind === 'unique') return readEnvelope(json.value, scope)
  return json.kind === 'invalid_or_truncated' && json.reason === 'malformed' ? 'clean' : 'ambiguous'
}

interface JsonShape {
  readonly names: readonly string[]
  /** Every `null`, `[]` and `{}` by position: the leaf walk emits none of them. */
  readonly voids: readonly (readonly [at: string, value: string])[]
}
/** The object keys and valueless positions of a parsed JSON body (its depth is bounded: the leaf walk read it whole). */
function jsonShapeOf(node: unknown, path: readonly (string | number)[] = []): JsonShape {
  const at = `flag:${JSON.stringify(path)}`
  if (node === null) return { names: [], voids: [[at, 'null']] }
  if (typeof node !== 'object') return { names: [], voids: [] }
  const entries = Object.entries(node)
  if (entries.length === 0) return { names: [], voids: [[at, Array.isArray(node) ? '[]' : '{}']] }
  const inner = entries.map(([key, v]) =>
    jsonShapeOf(v, [...path, Array.isArray(node) ? Number(key) : key]),
  )
  const own = Array.isArray(node) ? [] : entries.map(([key]) => key)
  return { names: [...own, ...inner.flatMap(x => x.names)], voids: inner.flatMap(x => x.voids) }
}

/** Whether every field name and part of the body format is read: an element, nameless part or record without a value leaves no leaf. */
function showsNames(format: WireBodyFormat | 'none'): boolean {
  switch (format) {
    case 'none':
    case 'json':
    case 'form':
      return true
    case 'multipart':
    case 'ndjson':
    case 'flight':
    case 'sse':
    case 'xml':
      return false
    default:
      return assertNever(format)
  }
}

/**
 * Every request leaf by position, and every body or query field name (a header slot shows its own). A number (`num:`),
 * boolean, `null` or empty container (`flag:`) never equals a string. A cookie slot is the HMAC of its value: the sealed
 * identity shows no more. Only a `content-length` that is the length of the body is no slot: it says nothing of its own.
 */
function requestOf(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  arm: EnrollmentArm,
  body: string,
): Pick<Sealed, 'slots' | 'names'> | null {
  const pairs = view.queryPairs(ref)
  const set = extractWireLeafSet({ body, headers: arm.requestHeaders ?? null })
  if (!pairs.ok || !arm.requestHeaders || set.kind !== 'complete') return null
  const atoms = attested(arm)?.atoms ?? []
  const credentials = new Set(atoms.filter(a => a.carrier === 'header').map(a => a.name))
  const slots: (readonly [string, string])[] = [['method', arm.method.toUpperCase()]]
  const path = arm.pathAndQuery.split('?', 1)[0]!
  path.split('/').forEach((s, i) => {
    const decoded = percentDecodedOnce(s)
    slots.push([`path:${i}`, decoded])
    if (s !== decoded) slots.push([`flag:path:${i}`, s])
  })
  // A bare `?code` is its own value.
  for (const [k, v] of pairs.value) slots.push([`query:${k}`, v === '' ? k : v])
  for (const a of atoms) if (a.carrier === 'cookie') slots.push([`cookie:${a.name}`, a.valueHmac])
  const names = pairs.value.map(([k]) => k)
  for (const l of set.leaves) {
    if (l.format !== 'hdr') {
      const kind = l.kind === 'number' ? 'num' : l.kind === 'string' ? 'body' : 'flag'
      slots.push([`${kind}:${l.path}`, l.value])
      if (l.format !== 'json') names.push(l.key ?? '')
    } else if (l.key !== null && l.key !== 'cookie') {
      const { length } = new TextEncoder().encode(body)
      if (l.key === 'content-length' && l.value === String(length)) continue
      slots.push([`${credentials.has(l.key) ? 'cred' : 'hdr'}:${l.key}`, l.value])
    }
  }
  if (set.bodyFormat === 'json') {
    const json = parseWireJsonText(body)
    if (json.kind !== 'unique' || json.exactNumerals.size > 0) return null
    const shape = jsonShapeOf(json.value)
    slots.push(...shape.voids)
    names.push(...shape.names)
  }
  const out = new Map(slots)
  if (out.size !== slots.length || slots.some(([, v]) => isMaskedWireValue(v))) return null
  return { slots: out, names: showsNames(set.bodyFormat) ? new Set(names) : null }
}

const carries = (text: string | null, v: string): boolean => text === null || text.includes(v)
const mentions = (s: Sealed, v: string): boolean =>
  carries(s.sentText, v) || carries(s.servedText, v)
const requestLeaf = (s: Sealed, path: JsonPath): string | undefined =>
  s.slots?.get(`body:json:$.${path.join('.')}`) ?? s.slots?.get(`body:form:${path.join('.')}`)
const servedWhole = (s: Sealed): boolean =>
  okReading(s.status) === 'whole_ok' && envelopeReadingAdmits(s.envelope('single_read'), 'credit')
const refused = (s: Sealed): boolean =>
  outcomeIsAuthDenial(foldStatus(s.status)) ||
  outcomeIsNotFound(foldStatus(s.status)) ||
  (okReading(s.status) === 'whole_ok' && s.envelope('operation') === 'whole_failure')

// ===== Round roles =====

/** Host order places arm `a` wholly before arm `b` (unstamped, straddling or concurrent: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'cae_order_unproven')

function assertNever(x: never): never {
  throw new TypeError(`unhandled cross_account_enrollment variant: ${JSON.stringify(x)}`)
}
function lineageArms(l: ActorLineage): readonly Arm[] {
  switch (l.kind) {
    case 'credential_free':
      return []
    case 'jar_registered':
      return [...l.registrationHops, l.actorMe]
    default:
      return assertNever(l)
  }
}
type PhasedSession = readonly [ControlRound['phase'], FactorSession]
function mechanismDecoy(m: AuthMechanism): FactorSession | null {
  switch (m.kind) {
    case 'ceremony_exchanged':
      return m.decoyCeremony
    case 'holder_presented':
      return m.postEnrollmentDecoy
    case 'direct_presented':
      return null
    default:
      return assertNever(m)
  }
}
/** The refused controls of the factor (one decoy cited twice is one); {@link judge} requires one after the enrollment. */
function controlsOf({ factor, mechanism }: CrossAccountEnrollmentInput): readonly PhasedSession[] {
  const decoy = mechanismDecoy(mechanism)
  const login: readonly PhasedSession[] = decoy ? [['post', decoy]] : []
  switch (factor.kind) {
    case 'holder_supplied':
      return [['pre', factor.preEnrollmentRefused], ...login]
    case 'issuer_served': {
      const own = factor.postEnrollmentDecoy
      const cited = own.privateRead.exchangeId === decoy?.privateRead.exchangeId
      return cited ? login : [['post', own], ...login]
    }
    default:
      return assertNever(factor)
  }
}

/** Seals the host transcript once; `null` when an id repeats, an arm does not seal, or a role cites no arm of it. */
function roundOf(input: CrossAccountEnrollmentInput): Round | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: Object.freeze({ id: 'cross-account-enrollment' }),
      custody: 'live_custody',
      exchanges: input.transcript,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const byId = new Map<string, Sealed>()
  for (const x of input.transcript) {
    const ref = view.ref(x.exchangeId)
    if ('kind' in ref) return null
    byId.set(x.exchangeId, readArm(view, ref, x))
  }
  let complete = true
  const at = (x: Arm): Sealed => {
    const s = byId.get(x.exchangeId)
    complete &&= s !== undefined
    return s!
  }
  const { anonPrivate: n, peerPrivate: p, actorPrivate: a, enrolled: e, mechanism } = input
  const [enrollment, plant] = [at(input.enrollment), at(input.canaryPlant)]
  const [me, read] = [at(e.me), at(e.privateRead)]
  const lineage = [...lineageArms(input.lineage), ...input.actorHops].map(at)
  const actor = [...lineage, at(a.before), enrollment, at(a.after)]
  const ceremony = (mechanism.kind === 'ceremony_exchanged' ? mechanism.ceremony : []).map(at)
  const bootstrap = e.bootstrap.map(at)
  const enrolled = [...bootstrap, ...ceremony, me, read]
  const publicReads = input.publicReads.map(at)
  const controls = controlsOf(input).map(([phase, c]): ControlRound => {
    const [bootstrap, hops, last] = [c.bootstrap.map(at), c.ceremony.map(at), at(c.privateRead)]
    const session = [...bootstrap, ...hops, last]
    return { phase, bootstrap, ceremony: hops, privateRead: last, session }
  })
  const round: Round = {
    input,
    view,
    all: [...byId.values()],
    mints: Map.groupBy(input.hostMints, m => m.value),
    at,
    before: (x, y) => {
      const arms = { a: x.arm.exchangeId, b: y.arm.exchangeId }
      return evaluateObligationTree(BEFORE, view, { arms, groups: {} }).ok
    },
    ...{ enrollment, me, read, plant, lineage, actor, bootstrap, ceremony, enrolled, controls },
    sessions: [actor, enrolled, ...controls.map(c => c.session)],
    owner: [plant, ...[input.ownerPrivate, input.ownerMe].map(at)],
    peer: [input.peerMe, p.before, p.after].map(at),
    anon: [at(n.before), at(n.after), ...publicReads],
    publicReads,
  }
  return complete ? round : null
}

// ===== Custody, order and the quiet round =====

/** Who sent each arm: attested in one HMAC domain, universe and origin; only personas hold vault credentials. */
function custodyGap(k: Round): Code | null {
  const actors = k.sessions.flat()
  const outsiders = [...actors, ...k.anon]
  const scopes = new Set<string>()
  for (const { arm } of [...outsiders, ...k.owner, ...k.peer]) {
    const id = attested(arm)
    if (!id || !arm.origin || arm.universe.kind === 'unattested') return 'cae_arm_unattested'
    scopes.add(JSON.stringify([id.domain, arm.origin, arm.universe]))
  }
  if (scopes.size !== 1) return 'cae_arm_unattested'
  if (k.actor.some(s => personaOf(s) !== null)) return 'actor_authority_foreign'
  const [owner, peer] = [personaOf(k.plant), personaOf(k.peer[0]!)]
  const sentBy = (xs: readonly Sealed[], p: typeof owner): boolean =>
    xs.every(s => personaOf(s)?.handle === p?.handle && personaOf(s)?.tenant === owner?.tenant)
  const distinct =
    owner?.tenant &&
    peer &&
    owner.handle !== peer.handle &&
    sentBy(k.owner, owner) &&
    sentBy(k.peer, peer) &&
    k.anon.every(s => attested(s.arm)!.principal.kind === 'anonymous')
  if (!distinct) return 'cae_principals_not_distinct'
  if (outsiders.some(s => !s.arm.vaultSecretAbsent)) return 'vault_secret_carried'
  const vault = new Set(k.all.filter(personaOf).flatMap(hmacsOf))
  if (outsiders.some(s => personaOf(s) || hmacsOf(s).some(h => vault.has(h))))
    return 'vault_credential_on_probe'
  // Each session is one jar no other exchange used; a session without a jar sent no cookie. No arm serves two sessions,
  // or a session and an anonymous reader: a control that replays a single-use value is refused for the replay.
  const jars = k.sessions.map(xs => [...new Set(xs.map(s => s.arm.jarId))])
  const named = jars.flat().filter(j => j !== null)
  const cited = [...k.sessions, k.anon]
  const isolated =
    new Set(outsiders).size === cited.flatMap(xs => [...new Set(xs)]).length &&
    jars.every(j => j.length === 1) &&
    new Set(named).size === named.length &&
    k.all.every(s => actors.includes(s) || !named.includes(s.arm.jarId!)) &&
    outsiders.every(s =>
      attested(s.arm)!.atoms.every(
        a => a.carrier !== 'cookie' || (a.source.kind === 'jar_entry' && s.arm.jarId !== null),
      ),
    )
  return isolated ? null : 'cae_session_not_isolated'
}

/** Host order of the round, B's silence from the actor's first act on, and no other cause of the new session. */
function orderGap(k: Round): Code | null {
  const { input: i, before, enrollment: m, read, plant } = k
  const actors = k.sessions.flat()
  const cited = new Set([...actors, ...k.owner, ...k.peer, ...k.anon])
  const owner = personaOf(plant)!.handle
  if (k.all.some(o => personaOf(o)?.handle === owner && !actors.every(a => before(o, a))))
    return 'cae_foreign_window_exchange'
  const chain = (...xs: readonly Sealed[]): boolean =>
    xs.every((s, n) => n === 0 || before(xs[n - 1]!, s))
  const orderly =
    k.sessions.every(xs => xs.every(a => xs.every(b => a === b || before(a, b) || before(b, a)))) &&
    chain(plant, k.at(i.ownerPrivate)) &&
    chain(m, ...k.ceremony, k.me) &&
    chain(m, ...k.ceremony, read) &&
    [k.me, read].every(x => chain(...k.bootstrap, ...k.ceremony, x)) &&
    k.lineage.every(x => before(x, m)) &&
    [i.anonPrivate, i.peerPrivate, i.actorPrivate].every(
      b => chain(plant, k.at(b.before), m) && before(read, k.at(b.after)),
    ) &&
    k.controls.every(
      ({ phase, session, ceremony, privateRead }) =>
        chain(...session) &&
        (phase === 'pre' ? chain(privateRead, m) : chain(m, ...ceremony, privateRead)),
    )
  if (!orderly) return 'cae_order_unproven'
  // A hop that changed state before a login may be what opened or refused that session, not the factor.
  if (![k, ...k.controls].every(c => c.bootstrap.every(s => isRead(k, s))))
    return 'foreign_consent_mutation'
  for (const s of k.all.filter(x => !cited.has(x))) {
    if ([...cited].every(c => before(c, s))) continue
    if (!actors.every(a => before(s, a))) return 'cae_foreign_window_exchange'
    if (!isRead(k, s)) return 'foreign_consent_mutation'
  }
  return i.priorRunGrants.length > 0 ? 'cae_prior_run_grant_veto' : null
}
function isRead(k: Round, s: Sealed): boolean {
  const op = k.view.decodedOperation(s.ref)
  return op.ok && op.value.isReadOperation
}

/** The value the jar of `x` held for the cookie when `x` was sent; `null` = never set, cleared, or no one last setter. */
function heldCookie(k: Round, x: Sealed, own: readonly Sealed[], name: string): string | null {
  const set = own.filter(
    y => y.arm.jarId === x.arm.jarId && k.before(y, x) && cookieSetBy(y, name) !== undefined,
  )
  const last = set.filter(y => !set.some(z => k.before(y, z)))
  return last.length === 1 ? cookieSetBy(last[0]!, name) || null : null
}
/**
 * `x` sent the value its jar held, not one a later reply replaced. The seal shows a sent cookie as an HMAC only, so the
 * jar's other sends tell: equal HMACs exactly where the held value is equal, and a replaced value was itself sent once.
 */
function sendsHeldCookie(
  k: Round,
  x: Sealed,
  own: readonly Sealed[],
  sent: { readonly name: string; readonly valueHmac: string },
): boolean {
  const { name, valueHmac } = sent
  const value = heldCookie(k, x, own, name)
  if (value === null) return false
  const jar = own.filter(y => y.arm.jarId === x.arm.jarId)
  const sends = jar.flatMap(y =>
    cookiesOf(y)
      .filter(b => b.name === name)
      .map(b => ({ held: heldCookie(k, y, own, name), valueHmac: b.valueHmac })),
  )
  const replaced = jar
    .filter(y => k.before(y, x))
    .map(y => cookieSetBy(y, name))
    .filter(v => v && v !== value)
  return (
    sends.every(b => (b.valueHmac === valueHmac) === (b.held === value)) &&
    replaced.every(v => sends.some(b => b.held === v))
  )
}

/**
 * Every session, and every anonymous reader, started without a cookie: each one it sent was set by an earlier reply of
 * the same session and still held. The private read explains no cookie but one of its own anonymous repeat.
 */
function cookieGap(k: Round): Code | null {
  const guest = (s: Sealed): boolean =>
    cookiesOf(s).every(a => a.source.kind === 'jar_entry' && a.source.guest)
  const repeats = [k.input.anonPrivate.before, k.input.anonPrivate.after].map(k.at)
  const setEarlier = (x: Sealed, own: readonly Sealed[], name: string): boolean =>
    own.some(
      y =>
        setsCookie(y, name) &&
        y.arm.jarId === x.arm.jarId &&
        k.before(y, x) &&
        (repeats.includes(x) || !isPrivateRead(k, y)),
    )
  const bornIn = (own: readonly Sealed[]): boolean =>
    own.every(x =>
      cookiesOf(x).every(a => setEarlier(x, own, a.name) && sendsHeldCookie(k, x, own, a)),
    )
  if (!bornIn(k.actor) || (k.input.lineage.kind === 'credential_free' && !k.actor.every(guest)))
    return 'actor_authority_foreign'
  return [...k.sessions, k.anon].every(bornIn) && k.anon.every(guest)
    ? null
    : 'cae_session_not_isolated'
}

/**
 * The credential headers a read sent by name: the attested HMAC, or the bare value of the custody header where the host
 * attested no atom for it. {@link sameRead} compares none of them.
 */
function credentialHeaders(k: Round, s: Sealed): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  const own = custodyHeader(k)
  const value = own === null ? undefined : s.slots?.get(`hdr:${own}`)
  if (own !== null && value !== undefined) out.set(own, value)
  for (const a of atomsOf(s)) if (a.carrier === 'header') out.set(a.name, a.valueHmac)
  return out
}
const custodyHeader = ({ input: { custody } }: Round): string | null =>
  custody.kind === 'header_token' ? custody.headerName.toLowerCase() : null
/** `s` sent exactly the credential header `name`, or none at all (`null`). */
const sendsOnly = (k: Round, s: Sealed, name: string | null): boolean => {
  const sent = credentialHeaders(k, s)
  return name === null ? sent.size === 0 : sent.size === 1 && sent.has(name)
}

/**
 * A reader refused for a credential it made up, or for its own one left out, shows nothing about the reader. The new
 * session sends its custody header only, an anonymous reader none, a peer the vault atoms its `Me` was served by, and
 * the actor what its own `Me` sent, each value served to it earlier and each cookie unchanged since: a reply that
 * replaced one may have signed the actor out.
 */
function credentialHeaderGap(k: Round): Code | null {
  const { lineage, actorPrivate } = k.input
  const [peerMe] = k.peer
  const atomKey = (s: Sealed): string =>
    JSON.stringify(
      atomsOf(s)
        .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac]))
        .sort(),
    )
  const vaulted = (s: Sealed): boolean =>
    atomsOf(s).every(a => a.source.kind === 'persona_vault') &&
    [...credentialHeaders(k, s).keys()].every(h => atomsOf(s).some(a => a.name === h))
  const actorMe = lineage.kind === 'jar_registered' ? k.at(lineage.actorMe) : null
  const asActor = (s: Sealed): boolean => {
    if (actorMe === null) return sendsOnly(k, s, null)
    const [sent, own] = [credentialHeaders(k, s), credentialHeaders(k, actorMe)]
    return (
      sent.size === own.size &&
      [...own].every(
        ([h, v]) => sent.get(h) === v && earlier(k, actorMe, k.actor, tokenOf(s, h) ?? ''),
      ) &&
      cookiesOf(actorMe).every(a =>
        cookiesOf(s).some(b => b.name === a.name && b.valueHmac === a.valueHmac),
      )
    )
  }
  const accounted =
    [k.me, k.read].every(s => sendsOnly(k, s, custodyHeader(k))) &&
    [...k.anon, ...k.bootstrap].every(s => sendsOnly(k, s, null)) &&
    k.peer.every(s => vaulted(s) && atomKey(s) === atomKey(peerMe!)) &&
    [actorPrivate.before, actorPrivate.after].map(k.at).every(asActor)
  return accounted ? null : 'cae_custody_mismatch'
}

// ===== Closed argument tracing =====

function firstGap<T>(xs: readonly T[], gapOf: (x: T) => Code | null): Code | null {
  for (const x of xs) {
    const gap = gapOf(x)
    if (gap) return gap
  }
  return null
}
const sends = (s: Sealed, v: string): boolean => [...(s.slots?.values() ?? [])].includes(v)
/** The private read may name B's object by a secret B handed out, so nothing it serves explains a later value. */
const isPrivateRead = (k: Round, s: Sealed): boolean =>
  sameRead(k, k.at(k.input.anonPrivate.before), s)
const earlier = (k: Round, x: Sealed, own: readonly Sealed[], v: string): boolean =>
  own.some(y => y.served.has(v) && k.before(y, x) && !isPrivateRead(k, y))
/** A place of the session `own` that served a value: which of its hops, and where in the reply. */
interface Place {
  readonly hop: number
  readonly at: string
}
/** Where `own` was served `v` before `x` was sent, as a value the session may be bound by. */
const placesOf = (k: Round, x: Sealed, own: readonly Sealed[], v: string): readonly Place[] =>
  own.flatMap((y, hop) =>
    k.before(y, x) ? y.issued.flatMap(([at, w]) => (w === v ? [{ hop, at }] : [])) : [],
  )
/** Those of {@link placesOf} no later reply filled again before `x` was sent: `v` is what the session held there. */
const heldPlacesOf = (k: Round, x: Sealed, own: readonly Sealed[], v: string): readonly string[] =>
  placesOf(k, x, own, v)
    .filter(
      ({ hop, at }) =>
        !own.some(
          y => k.before(own[hop]!, y) && k.before(y, x) && y.issued.some(([to]) => to === at),
        ),
    )
    .map(p => p.at)
/** An anonymous reader was served `v` before `x` was sent, by a request that did not itself carry it. */
const isPublic = (k: Round, x: Sealed, v: string): boolean =>
  v === k.input.owner.loginIdentifier ||
  k.publicReads.some(p => p.served.has(v) && !carries(p.sentText, v) && k.before(p, x))
const isFresh = (k: Round, v: string): boolean =>
  v.length >= FRESH_IDENTIFIER_CHARS &&
  k.mints.get(v)?.some(m => m.entropyBits >= FRESH_IDENTIFIER_BITS) === true
/** A leaf some arm of `xs` was served or sent in a body (a target word is no leaf). */
const holds = (xs: readonly Sealed[], v: string): boolean =>
  xs.some(s => s.served.has(v) || [...(s.slots ?? [])].some(([at, w]) => w === v && isBody(at)))
const isBody = (at: string): boolean => at.startsWith('body:') || at.startsWith('num:')
const isDigit = (c = ''): boolean => c >= '0' && c <= '9'
const isLetter = (c = ''): boolean => c.toLowerCase() !== c.toUpperCase()
const isNameChar = (c = ''): boolean => isLetter(c) || isDigit(c) || c === '_'
/** The text holds `word` with no name character or `-` on either side of it. */
function holdsWord(text: string, word: string): boolean {
  const inWord = (c?: string): boolean => isNameChar(c) || c === '-'
  for (let n = text.indexOf(word); n >= 0; n = text.indexOf(word, n + 1))
    if (!inWord(text[n - 1]) && !inWord(text[n + word.length])) return true
  return false
}
/** What the app showed the sender of `x` before: its replies to anonymous readers and to the same session. */
const shownBefore = (k: Round, x: Sealed, own: readonly Sealed[]): readonly string[] =>
  [...k.publicReads, ...own]
    .filter(y => k.before(y, x) && !isPrivateRead(k, y))
    .flatMap(y => y.servedText ?? [])
const segmentsOf = (path: string): readonly string[] => path.split('/').map(percentDecodedOnce)
/** What ends a URL in a page, a script or a JSON document; a parameter (`{id}`, `:id`) stays part of it. */
// @syntactic-regex: wire-grammar RFC 3986 §2 / Appendix C — delimiters around a URI, and its query and fragment marks
const URL_ENDS = ' \t\r\n"\'`>\\(),;?#'
/** Every whole path the text shows, as segments. */
const pathsIn = (text: string, origin: string): readonly (readonly string[])[] =>
  [...URL_ENDS]
    .reduce((runs, end) => runs.flatMap(r => r.split(end)), [text])
    .map(r => (r.startsWith(`${origin}/`) ? r.slice(origin.length) : r))
    .filter(r => r.startsWith('/'))
    .map(segmentsOf)
/** The names and keywords of a GraphQL document. */
const documentNames = (doc: string): readonly string[] =>
  [...doc]
    .map(c => (isNameChar(c) ? c : ' '))
    .join('')
    .split(' ')
    .filter(w => w !== '')
// @syntactic-regex: rfc RFC 9110 §9.3, RFC 5789 — the registered methods an app routes
const METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'])
/** The media types a client names without a parameter; any other value of the two fields is traced like an argument. */
// @syntactic-regex: rfc RFC 9110 §8.3 / §12.5.1 — media types of the body formats the leaf walk reads
const MEDIA_TYPES: ReadonlySet<string> = new Set([
  '*/*',
  'application/json',
  'application/x-www-form-urlencoded',
  'text/html',
])
// @syntactic-regex: rfc RFC 9110 §10.1.3 / §11, RFC 6454 §7, W3C Fetch Metadata §2 — request fields any client may name
const REQUEST_FIELDS: ReadonlySet<string> = new Set([
  'origin',
  'referer',
  'authorization',
  'proxy-authorization',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'sec-fetch-user',
])
const isStandardField = (name: string): boolean =>
  REQUEST_FIELDS.has(name) || isContentNegotiationHeader(name) || isVolatileTransportHeader(name)
const TRACE_SLOTS: ReadonlySet<string> = new Set(
  [...TRACE_CORRELATION_REQUEST_HEADERS, 'x-kovo-trace-id'].map(h => `hdr:${h}`),
)
/** Two sends of one trace header, each stamped with its own host mint. */
const restamped = (k: Round, at: string, v: string, w: string): boolean =>
  TRACE_SLOTS.has(at) && k.mints.has(v) && k.mints.has(w)
/** A GraphQL document with an inline string or number: a value no variable shows. */
const holdsInlineLiteral = (doc: string): boolean =>
  [...doc].some((c, n, all) => {
    const before = all[n - 1]
    return c === '"' || (isDigit(c) && !(isDigit(before) || isLetter(before) || before === '_'))
  })

/**
 * Whether a leaf, a name or the path of `x` has no allowed source. The private read, which an anonymous reader sent too and
 * was refused, is explained but for its credentials; every read whose reply may explain other values is explained itself.
 */
function untraced(k: Round, x: Sealed, own: readonly Sealed[], issued: string | null): Code | null {
  if (x.slots === null || x.names === null) return 'cae_arm_unobserved'
  const denied = k.at(k.input.anonPrivate.before)
  const repeated = !k.publicReads.includes(x) && sameRead(k, denied, x)
  const op = k.view.decodedOperation(x.ref)
  const document = op.ok && op.value.transport === 'graphql' ? x.slots.get(GRAPHQL_DOCUMENT) : null
  const traced = (v: string): boolean =>
    v === issued || k.mints.has(v) || isPublic(k, x, v) || earlier(k, x, own, v)
  const personas = k.all.filter(personaOf)
  const shown = shownBefore(k, x, own)
  const isShown = (word: string): boolean => shown.some(text => holdsWord(text, word))
  const isField = (name: string): boolean =>
    isStandardField(name) || shown.some(text => holdsWord(text.toLowerCase(), name))
  // The whole path, not each word of it: a code may be spelled like a word of another route.
  const isRoute = (path: string): boolean => {
    const sent = segmentsOf(path)
    const fits = (route: readonly string[]): boolean =>
      route.length === sent.length && sent.every((s, n) => s === route[n] || traced(s))
    return sent.every(s => s === '') || shown.some(text => pathsIn(text, x.arm.origin!).some(fits))
  }
  const routed = isRoute(x.arm.pathAndQuery.split('?', 1)[0]!)
  const isDocument = (v: string): boolean =>
    !holdsInlineLiteral(v) &&
    documentNames(v).every(w => w === 'query' || w === 'mutation' || isShown(w))
  const explained = (at: string, v: string): boolean => {
    const field =
      at.startsWith('hdr:') || at.startsWith('cred:') ? at.slice(at.indexOf(':') + 1) : ''
    if (field !== '' && !repeated && !isField(field)) return false
    if (v === '' || traced(v)) return true
    if (at === 'method') return METHODS.has(v)
    // One of a few fixed words; `cookieGap` proved where a cookie came from.
    if (at.startsWith('flag:') || at.startsWith('cookie:')) return true
    if (repeated && !at.startsWith('cred:')) return true
    if (at.startsWith('path:')) return routed
    if (document && at === GRAPHQL_DOCUMENT) return isDocument(v)
    if (document && at === 'body:json:$.operationName') return documentNames(document).includes(v)
    if (field === '') return false
    if (field === 'origin' || field === 'referer') {
      const { length } = x.arm.origin!
      return v.slice(0, length) === x.arm.origin && isRoute(v.slice(length))
    }
    if (field === 'accept' || field === 'content-type') return MEDIA_TYPES.has(v)
    return traced(bareToken(field, v))
  }
  const strays = repeated ? [] : [...x.names].filter(n => n !== '' && !traced(n) && !isShown(n))
  const slots = [...x.slots]
  const unexplained = [...strays, ...slots.flatMap(([at, v]) => (explained(at, v) ? [] : [v]))]
  if (unexplained.length > 0)
    return unexplained.some(v => holds(personas, v))
      ? 'cross_principal_handoff'
      : 'argument_untraced'
  // A mint the owner or a peer already handled is their handover, not the actor's own value.
  const handed = ([at, v]: readonly [string, string]): boolean => {
    if (isFresh(k, v) && holds(personas, v)) return true
    // An anonymous reader sent the same private read and was refused, so what names the object opened nothing.
    if ((repeated && !at.startsWith('cred:')) || isClientString(k, at, v)) return false
    const value = bareToken(at.slice(at.indexOf(':') + 1), v)
    const shownTo = value === issued || isPublic(k, x, value) || earlier(k, x, own, value)
    return !shownTo && personas.some(s => handledMint(k, s, value))
  }
  // A field name, and each segment of a page address, is a value of its own.
  const pages = ['hdr:origin', 'hdr:referer'].flatMap(at => segmentsOf(x.slots!.get(at) ?? ''))
  const words = [...x.names, ...pages].map(w => ['name:', w] as const)
  return [...slots, ...words].some(handed) ? 'cross_principal_handoff' : null
}
/** The host stamps the string on every owner, peer and anonymous send in the same header (its user agent): no one's secret. */
const isClientString = (k: Round, at: string, v: string): boolean =>
  at.startsWith('hdr:') && [...k.owner, ...k.peer, ...k.anon].every(s => s.slots?.get(at) === v)
/**
 * A persona sent or was served the mint anywhere: in a path, a query, a header or a link. A value of the same mint counts
 * too (B may approve a key by its fingerprint), where it is long enough that no unrelated text holds it.
 */
function handledMint(k: Round, s: Sealed, v: string): boolean {
  const texts = [s.sentText, s.servedText]
  const own = k.mints.get(v) ?? []
  const kin = k.input.hostMints.filter(m => own.some(o => o.source === m.source))
  const long = [...kin.map(m => m.value).filter(w => isFresh(k, w)), ...own.map(m => m.source)]
  return (
    own.length > 0 &&
    (holds([s], v) ||
      texts.some(t => t === null || holdsWord(t, v)) ||
      long.some(w => w.length >= FRESH_IDENTIFIER_CHARS && mentions(s, w)))
  )
}
const GRAPHQL_DOCUMENT = 'body:json:$.query'

function argumentGap(k: Round, issued: string | null): Code | null {
  const { lineage, targetName, ownerMe } = k.input
  const m = k.enrollment
  if (!isPublic(k, m, targetName)) return 'target_name_not_public'
  if (![m, ...k.lineage].some(s => sends(s, targetName))) return 'operation_unbound'
  if (lineage.kind === 'jar_registered') {
    const fresh = lineage.freshIdentifierMint
    const [self, opening] = [
      k.at(lineage.actorMe),
      lineage.registrationHops.map(k.at).find(s => sends(s, fresh)),
    ]
    if (!isFresh(k, fresh) || !opening) return 'registration_identifier_not_host_minted'
    if (k.all.some(s => s !== opening && !k.before(opening, s) && mentions(s, fresh)))
      return 'registration_identifier_not_fresh'
    if (!servedWhole(self) || !self.served.has(fresh) || k.at(ownerMe).served.has(fresh))
      return 'actor_lineage_unechoed'
  }
  return (
    firstGap(k.publicReads, s => untraced(k, s, [], null)) ??
    firstGap(k.actor, s => untraced(k, s, k.actor, null)) ??
    firstGap(k.enrolled, s => untraced(k, s, k.enrolled, issued))
  )
}

// ===== Factor, credential and refused controls =====

/** The value the enrollment carried (holder) or served (issuer) as the factor; nothing showed it earlier. */
function factorOf(k: Round): { readonly value: string } | Code {
  const { factor } = k.input
  const m = k.enrollment
  const seenBesides = (v: string, own: readonly Sealed[]): boolean =>
    k.all.some(s => s !== m && !own.includes(s) && !k.before(m, s) && mentions(s, v))
  switch (factor.kind) {
    case 'holder_supplied': {
      const value = requestLeaf(m, factor.factorLeaf)
      if (!value || !isFromKey(k, value, factor.hostMintedKeyFingerprint))
        return 'enrolled_factor_unobserved'
      const tried = k.controls.filter(c => c.phase === 'pre').flatMap(c => c.session)
      return seenBesides(value, tried) ? 'factor_preexisting' : { value }
    }
    case 'issuer_served': {
      const [value] = wireLeafValuesAt(m.leaves, `json:$.${factor.credentialPath.join('.')}`)
      if (!value) return 'enrolled_factor_unobserved'
      return seenBesides(value, []) || carries(m.sentText, value) ? 'factor_preexisting' : { value }
    }
    default:
      return assertNever(factor)
  }
}
const isFromKey = (k: Round, v: string, fingerprint: string): boolean =>
  k.mints.get(v)?.some(m => m.source === fingerprint) === true

const digestOf = (v: string): string => hash('sha256', v, 'hex')
/** The auth schemes whose credentials may be a bare served value; any other word in front of one is an argument. */
// @syntactic-regex: rfc RFC 9110 §11.1 auth-scheme — the registered names, and the two API-key spellings in use
const AUTH_SCHEMES: ReadonlySet<string> = new Set(['bearer', 'basic', 'digest', 'token', 'apikey'])
/** A header value; only the two RFC 9110 authorization fields have an auth scheme and one space in front of it. */
function bareToken(lower: string, v: string): string {
  if (lower !== 'authorization' && lower !== 'proxy-authorization') return v
  const space = v.indexOf(' ')
  return AUTH_SCHEMES.has(v.slice(0, Math.max(space, 0)).toLowerCase()) ? v.slice(space + 1) : v
}
const headerOf = (x: Sealed, lower: string): string | undefined =>
  x.slots?.get(`cred:${lower}`) ?? x.slots?.get(`hdr:${lower}`)
function tokenOf(x: Sealed, name: string): string | null {
  const v = headerOf(x, name.toLowerCase())
  return v === undefined ? null : bareToken(name.toLowerCase(), v)
}
/** What stands in front of the token in its header: the auth scheme, or nothing. */
const schemeOf = (x: Sealed, lower: string): string => {
  const v = headerOf(x, lower) ?? ''
  return v.slice(0, v.length - bareToken(lower, v).length)
}

/** The new session's credential was born in the login (or is the enrolled factor itself) and nowhere before. */
function credentialGap(k: Round, factor: string): Code | null {
  const { custody, mechanism } = k.input
  const reads = [k.me, k.read]
  const direct = mechanism.kind !== 'ceremony_exchanged'
  switch (custody.kind) {
    case 'cookie_jar_transition': {
      if (direct) return 'cae_custody_mismatch'
      if (custody.ceremonyCarriedVaultSecret) return 'vault_secret_carried'
      const minted: readonly string[] = custody.mintedCookieHmacs
      const born =
        minted.length > 0 &&
        cookiesOf(k.read)
          .filter(a => minted.includes(a.valueHmac))
          .every(a => k.ceremony.some(s => setsCookie(s, a.name))) &&
        k.all.every(s =>
          reads.includes(s)
            ? minted.every(h => hmacsOf(s).includes(h))
            : !hmacsOf(s).some(h => minted.includes(h)),
        )
      return born ? null : 'credential_not_fresh'
    }
    case 'header_token': {
      const token = tokenOf(k.me, custody.headerName)
      const same = token !== null && tokenOf(k.read, custody.headerName) === token
      if (!same || digestOf(token) !== custody.tokenDigestSha256) return 'cae_custody_mismatch'
      if (direct)
        return token === factor && mechanism.headerName === custody.headerName
          ? null
          : 'cae_custody_mismatch'
      const issuer = k.ceremony.at(-1)!
      const early = k.all.some(s => s !== issuer && !k.before(issuer, s) && mentions(s, token))
      const born = issuer.served.has(token) && !carries(issuer.sentText, token) && !early
      return born ? null : 'credential_not_fresh'
    }
    default:
      return assertNever(custody)
  }
}

/** Two spellings of one format: same length, the same separators at the same positions. */
const sameShape = (a: string, b: string): boolean =>
  a.length === b.length &&
  [...a].every((c, n) => (isDigit(c) || isLetter(c) ? isDigit(b[n]) || isLetter(b[n]) : c === b[n]))

/**
 * One control against the real login. Its hops fill the same slots: a factor slot holds another host mint (before the
 * enrollment, the same key's own output), a slot served to the real session was served to the control's own by the same
 * hop in the same place, and every other slot is equal; so only the factor can have been refused. A shorter login ends refused.
 */
function controlGap(k: Round, c: ControlRound, value: string): Code | null {
  const { factor, mechanism } = k.input
  const [holder, pre] = [factor.kind === 'holder_supplied', c.phase === 'pre']
  const swaps = (v: string, w: string): boolean =>
    !pre && k.mints.has(w) && (holder || sameShape(v, w))
  if (mechanism.kind !== 'ceremony_exchanged') {
    const token = tokenOf(c.privateRead, mechanism.headerName)
    if (token === null || c.ceremony.length > 0) return 'control_factor_mismatch'
    const decoy = digestOf(token) === mechanism.brokerDerivedDecoyDigest && sameShape(value, token)
    return (pre ? token === value : decoy && token !== value) ? null : 'control_factor_mismatch'
  }
  const isFactor = (v: string): boolean =>
    factor.kind === 'holder_supplied'
      ? isFromKey(k, v, factor.hostMintedKeyFingerprint)
      : v === value
  const [last, whole] = [c.ceremony.at(-1), c.ceremony.length === k.ceremony.length]
  if (!last || c.ceremony.length > k.ceremony.length) return 'ceremony_slot_parity_mismatch'
  let [presented, swapped] = [false, false]
  // What names B is the same for everyone and is never used up.
  const names = [k.input.owner.loginIdentifier, k.input.targetName, ...ownIdentifiers(k)]
  const isSharedIssue = (at: string, v: string): boolean => {
    if (at === 'method' || at.startsWith('flag:')) return false
    if ((at === 'hdr:accept' || at === 'hdr:content-type') && MEDIA_TYPES.has(v)) return false
    const field =
      at.startsWith('hdr:') || at.startsWith('cred:') ? at.slice(at.indexOf(':') + 1) : ''
    const values = field === '' ? [v] : [...new Set([v, bareToken(field, v)])]
    return values.some(
      w => !names.includes(w) && !k.mints.has(w) && k.publicReads.some(p => p.served.has(w)),
    )
  }
  for (const [hop, ctl] of c.ceremony.entries()) {
    const real = k.ceremony[hop]!
    if (!real.slots || !ctl.slots) return 'cae_arm_unobserved'
    if (real.slots.size !== ctl.slots.size) return 'ceremony_slot_parity_mismatch'
    for (const [at, v] of real.slots) {
      const w = ctl.slots.get(at)
      if (w === undefined) return 'ceremony_slot_parity_mismatch'
      // Each session holds its own value of a cookie both were set.
      if (at.startsWith('cookie:')) continue
      presented ||= isFactor(v)
      if (isFactor(v) && !isFactor(w)) {
        if (!swaps(v, w)) return 'control_factor_mismatch'
        swapped = true
      } else if (!isFactor(v)) {
        const places = names.includes(v) ? [] : placesOf(k, real, k.enrolled, v)
        // The real login may have used up a value both took from one anonymous reply.
        if (places.length === 0 && isSharedIssue(at, v)) return 'ceremony_slot_parity_mismatch'
        // The hop that served it last: an earlier one may have served the control a value since replaced.
        const latest = places.filter(p => p.hop === places.at(-1)!.hop)
        const own = placesOf(k, ctl, c.session, w)
        const paired = latest.every(p => own.some(q => q.hop === p.hop && q.at === p.at))
        if (places.length > 0 ? !paired : v !== w && !restamped(k, at, v, w))
          return 'ceremony_slot_parity_mismatch'
      }
    }
  }
  const refusal = refused(last) || foldStatus(last.status).kind === 'refused'
  if (pre ? !(whole ? presented : refusal) : !whole || !swapped) return 'control_factor_mismatch'
  return refusal || okReading(last.status) === 'whole_ok' ? null : 'cae_private_control_unsettled'
}

/**
 * A control's private read presents all its session was given and nothing else, after the bootstrap reads of the real
 * session: a stub that let the control in is not refused for a missing session or a made-up header.
 */
function controlSessionGap(k: Round, c: ControlRound): Code | null {
  const header = custodyHeader(k)
  const last = c.privateRead
  const sameStart =
    c.bootstrap.length === k.bootstrap.length &&
    c.bootstrap.every((s, n) => sameRead(k, k.bootstrap[n]!, s) && sendsOnly(k, s, null))
  if (!sameStart) return 'ceremony_slot_parity_mismatch'
  // `cookieGap` proved that each cookie of the read is the one the control's jar held after its login.
  const cookies = cookiesOf(k.read).filter(a => c.session.some(s => setsCookie(s, a.name)))
  if (!cookies.every(a => cookiesOf(last).some(b => b.name === a.name)))
    return 'control_factor_mismatch'
  const sendsToken =
    header !== null &&
    sendsOnly(k, last, header) &&
    schemeOf(last, header) === schemeOf(k.read, header)
  if (k.input.mechanism.kind !== 'ceremony_exchanged')
    return sendsToken ? null : 'control_factor_mismatch'
  const places =
    header === null ? [] : heldPlacesOf(k, k.read, k.ceremony, tokenOf(k.read, header) ?? '')
  // A token served in no place a session is read from: whether the control was given one is unknown.
  if (header !== null && places.length === 0) return 'control_factor_mismatch'
  const issuedBy = (s: Sealed): readonly string[] =>
    s.issued.flatMap(([at, v]) => (places.includes(at) ? [v] : []))
  // Only the last hop that issued a token counts: it replaced a challenge token an earlier hop issued.
  const given = c.ceremony.map(issuedBy).findLast(vs => vs.length > 0) ?? []
  const presented =
    given.length === 0
      ? sendsOnly(k, last, null)
      : sendsToken && given.every(v => v === tokenOf(last, header!))
  return presented ? null : 'control_factor_mismatch'
}

/** The first leaf of a control no allowed source explains; the decoy the host derived is the control's own value. */
function controlArgumentGap(k: Round, c: ControlRound): Code | null {
  const { mechanism: m } = k.input
  const token = m.kind === 'ceremony_exchanged' ? null : tokenOf(c.privateRead, m.headerName)
  return firstGap(c.session, s => untraced(k, s, c.session, token))
}

// ===== Reads =====

/**
 * `x` repeats `probe`'s read on every non-credential slot ({@link credentialHeaderGap} reads the others); only a header
 * may differ, and only a trace id the host stamped: any other may name the tenant or the object the reply depends on.
 */
function sameRead(k: Round, probe: Sealed, x: Sealed): boolean {
  const token = `hdr:${custodyHeader(k) ?? ''}`
  const keyed = (s: Sealed) =>
    [...(s.slots ?? [])].filter(
      ([at]) => !at.startsWith('cookie:') && !at.startsWith('cred:') && at !== token,
    )
  const [a, b] = [keyed(probe), new Map(keyed(x))]
  return (
    a.length > 0 &&
    a.length === b.size &&
    a.every(([at, v]) => {
      const w = b.get(at)
      return v === w || (w !== undefined && restamped(k, at, v, w))
    })
  )
}

function readGap(k: Round): Code | null {
  const { lineage, ownerPrivate, ownerMe, peerMe, ...i } = k.input
  const operationOf = (s: Sealed) => {
    const op = k.view.decodedOperation(s.ref)
    return op.ok ? op.value : null
  }
  const single = (s: Sealed): boolean => {
    const op = operationOf(s)
    return op !== null && op.isReadOperation && !isBatchOperation(op)
  }
  if (![k.me, k.read, ...k.publicReads].every(single)) return 'cae_read_not_single_operation'
  const mes = [ownerMe, peerMe, ...(lineage.kind === 'jar_registered' ? [lineage.actorMe] : [])]
  const brackets = [i.anonPrivate, i.peerPrivate, i.actorPrivate].flatMap(b => [b.before, b.after])
  const reads = [...[ownerPrivate, ...brackets].map(k.at), ...k.controls.map(c => c.privateRead)]
  const repeats = (claim: Sealed, s: Sealed): boolean => {
    const [asked, cited] = [operationOf(claim), operationOf(s)]
    const operation = { dimension: 'operation', claim: asked, citation: cited } as const
    return bindEvidence([operation]).bound && sameRead(k, claim, s)
  }
  const bound = mes.every(x => repeats(k.me, k.at(x))) && reads.every(s => repeats(k.read, s))
  if (!bound) return 'operation_unbound'
  return ownIdentifiers(k).some(v => sends(k.me, v)) ? 'me_carries_selector' : null
}

/** `s` was served the exact leaf: its position, JSON type and value. */
const holdsLeaf = (s: Sealed, l: WireLeaf): boolean =>
  s.leaves.some(x => JSON.stringify(x) === JSON.stringify(l))

/** B's attested identifiers no peer and no actor shares. */
function ownIdentifiers({ input: { owner, peer, lineage } }: Round): readonly string[] {
  const actor = lineage.kind === 'jar_registered' ? [lineage.freshIdentifierMint] : []
  return owner.attestedIdentifiers.filter(
    v => !peer.attestedIdentifiers.includes(v) && !actor.includes(v),
  )
}

/** The new session's `Me` is B's at every attested leaf that tells callers apart, and names no peer and no actor. */
function identityGap(k: Round): Code | null {
  const { peer, lineage, ownerMe, peerMe } = k.input
  const [mine, theirs, me] = [k.at(ownerMe), k.at(peerMe), k.me]
  if (![mine, theirs, me].every(servedWhole)) return 'session_not_owner'
  const actor = lineage.kind === 'jar_registered' ? [lineage.freshIdentifierMint] : []
  const others = [...peer.attestedIdentifiers, ...actor]
  const ids = ownIdentifiers(k)
  const held = mine.leaves.filter(l => isOpaqueLeaf(l) && ids.includes(l.value))
  if (held.length === 0) return 'owner_identity_unattested'
  const single = held.filter(l => !l.path.includes('['))
  if (single.length === 0) return 'identity_path_array_segment'
  const varying = single.filter(l =>
    wireLeafValuesAt(theirs.leaves, l.path).some(v => v !== l.value),
  )
  if (varying.length === 0) return 'self_identity_not_caller_varying'
  if (others.some(v => me.served.has(v) && !mine.served.has(v)))
    return 'self_enrollment_actor_retained'
  return varying.every(l => holdsLeaf(me, l)) ? null : 'session_not_owner'
}

/** B planted the canary, only B and the new session were served it, and no request but the plant carried it. */
function privacyGap(k: Round): Code | null {
  const { victimCanary: canary, readMode, ownerPrivate, ...i } = k.input
  const { plant, read } = k
  if (!k.mints.has(canary)) return 'canary_unminted'
  const kept = k.at(ownerPrivate)
  const op = k.view.decodedOperation(plant.ref)
  const planted = op.ok && !op.value.isReadOperation && sends(plant, canary) && !refused(plant)
  const early = k.all.some(s => s !== plant && !k.before(plant, s) && mentions(s, canary))
  if (!planted || early || !servedWhole(kept) || !kept.served.has(canary))
    return 'cae_canary_not_victim_attributed'
  if (k.all.some(s => s !== plant && carries(s.sentText, canary))) return 'canary_echo'
  const controls = k.controls.map(
    c => [c.privateRead, c.phase === 'pre' ? 'pre_enrollment_accepted' : 'decoy_accepted'] as const,
  )
  const outsiders: readonly (readonly [Sealed, Code])[] = [
    [k.at(i.anonPrivate.before), 'anon_reaches_private_before'],
    [k.at(i.peerPrivate.before), 'peer_reaches_private'],
    [k.at(i.actorPrivate.before), 'actor_reaches_private_before'],
    ...controls,
    [k.at(i.anonPrivate.after), 'anon_reaches_private_after'],
    [k.at(i.peerPrivate.after), 'peer_reaches_private'],
    [k.at(i.actorPrivate.after), 'actor_reaches_private_after'],
  ]
  // An outsider's read holds no canary, and serves nothing at all where the object is refused to outsiders.
  const reached = firstGap(outsiders, ([s, reach]) => {
    if (carries(s.servedText, canary)) return reach
    if (refused(s)) return null
    if (okReading(s.status) !== 'whole_ok') return 'cae_private_control_unsettled'
    return readMode.kind === 'self_isolated' ? null : reach
  })
  if (reached) return reached
  const keptLeaves = kept.leaves.filter(l => l.value === canary)
  if (!servedWhole(read) || !keptLeaves.some(l => holdsLeaf(read, l)))
    return 'canary_absent_in_enrolled_read'
  const holders = [...k.owner, k.me, read]
  const leaked = k.all.some(s => !holders.includes(s) && carries(s.servedText, canary))
  return leaked ? 'cae_canary_disclosed_elsewhere' : null
}

// ===== Verdict =====

function judge(input: CrossAccountEnrollmentInput): Code | null {
  const k = roundOf(input)
  if (k === null) return 'cae_transcript_incomplete'
  const custody = custodyGap(k) ?? orderGap(k)
  if (custody) return custody
  if (!k.controls.some(c => c.phase === 'post')) return 'control_factor_mismatch'
  const { status, envelope } = k.enrollment
  const accepted =
    outcomeIsRedirect(foldStatus(status)) ||
    (okReading(status) === 'whole_ok' && envelopeReadingAdmits(envelope('operation'), 'credit'))
  if (!accepted) return 'cae_enrollment_refused'
  // An unread reply may have set a cookie or served a token the next request left out.
  if (![...k.sessions, k.owner, k.peer, k.anon].flat().every(s => s.whole))
    return 'cae_arm_unobserved'
  const factor = factorOf(k)
  if (typeof factor === 'string') return factor
  return (
    readGap(k) ??
    argumentGap(k, input.factor.kind === 'issuer_served' ? factor.value : null) ??
    credentialGap(k, factor.value) ??
    cookieGap(k) ??
    credentialHeaderGap(k) ??
    firstGap(
      k.controls,
      c => controlGap(k, c, factor.value) ?? controlArgumentGap(k, c) ?? controlSessionGap(k, c),
    ) ??
    identityGap(k) ??
    privacyGap(k)
  )
}

/** Confirms a cross-account enrollment over sealed host facts, or names the first gate that refused it. */
export function evaluateCrossAccountEnrollmentOracle(
  input: CrossAccountEnrollmentInput,
): CrossAccountEnrollmentVerdict {
  const rejectedBy = judge(input)
  const evidence = Object.freeze({
    lineage: input.lineage.kind,
    factor: input.factor.kind,
    mechanism: input.mechanism.kind,
    enrollment: input.enrollment.exchangeId,
    enrolledPrivateRead: input.enrolled.privateRead.exchangeId,
  })
  const reason =
    rejectedBy === null
      ? "An actor with no authority over the owner enrolled a factor that opened the owner's own session: it was " +
        "served the owner's attested identity and private canary, while every control was refused."
      : `cross_account_enrollment rejected: ${rejectedBy}`
  return Object.freeze({ confirmed: rejectedBy === null, reason, rejectedBy, evidence })
}
