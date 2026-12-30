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
 *  - closed arguments: every string / number leaf the actor or the new session sent is a host mint, was served earlier to
 *    the same session or to an anonymous reader, or is B's login identifier. A word-shaped path segment is route text
 *    unless only B's own traffic holds it;
 *  - factor: first seen in the enrollment, and every {@link FactorOrigin} x {@link AuthMechanism} pair carries a refused
 *    control whose slots match the real login (a per-session token must come from the control's own session);
 *  - `Me` partition over host-attested identifiers, and a private read no peer, anonymous, actor or control session got;
 *  - a quiet round: nothing but the canary plant changed state before it, and no uncited exchange ran inside it.
 */
import { hash } from 'node:crypto'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { SightingUniverse } from '../../core/coverage/surface-ledger-types.ts'
import { isContentNegotiationHeader } from '../../core/http/header-read.ts'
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
import {
  credentialValueAtoms,
  isMaskedWireValue,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsNotFound,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import { extractWireLeafSet, wireLeafValuesAt, type WireLeaf } from '../wire-leaves.ts'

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

/** One sealed arm. `slots` = every request leaf by position (`null` = unread or repeated); texts `null` = a cut body. */
interface Sealed {
  readonly arm: EnrollmentArm
  readonly ref: AttestedExchangeRef
  readonly slots: ReadonlyMap<string, string> | null
  readonly served: ReadonlySet<string>
  readonly leaves: readonly WireLeaf[]
  readonly sentText: string | null
  readonly servedText: string | null
  readonly status: number
  /** The structured outcome of the reply; a cut or repeated-key body has no single one (`ambiguous`). */
  readonly envelope: (scope: EnvelopeScope) => EnvelopeReading
}
interface ControlRound {
  readonly phase: 'pre' | 'post'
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
  readonly ceremony: readonly Sealed[]
  readonly enrolled: readonly Sealed[]
  readonly controls: readonly ControlRound[]
  readonly sessions: readonly (readonly Sealed[])[]
  readonly owner: readonly Sealed[]
  readonly peer: readonly Sealed[]
  readonly anon: readonly Sealed[]
}

const isOpaqueLeaf = (l: WireLeaf): boolean => l.kind === 'string' || l.kind === 'number'
const attested = (x: EnrollmentArm) => (x.armIdentity?.kind === 'attested' ? x.armIdentity : null)
const personaOf = (s: Sealed) => {
  const p = attested(s.arm)?.principal
  return p?.kind === 'persona' ? p : null
}
const hmacsOf = (s: Sealed): readonly string[] => attested(s.arm)?.atoms.map(a => a.valueHmac) ?? []

function readArm(view: EvidenceView, ref: AttestedExchangeRef, arm: EnrollmentArm): Sealed {
  const body = (plane: 'request' | 'response'): string | null => {
    const raw = view.rawBodyText(ref, plane)
    if ('kind' in raw) return raw.suffix === 'envelope_absent' ? '' : null
    return view.read(raw)
  }
  const [sent, reply] = [body('request'), body('response')]
  const res = extractWireLeafSet({ body: reply, headers: arm.responseHeaders ?? null })
  const served = new Set<string>()
  for (const l of res.leaves.filter(isOpaqueLeaf)) {
    served.add(l.value)
    if (l.format === 'cookie') served.add(percentDecodedOnce(l.value))
  }
  if (res.kind === 'opaque')
    for (const t of htmlTokens(reply ?? ''))
      for (const v of [htmlAttributeOf(t, 'value'), htmlAttributeOf(t, 'content')])
        if (v !== undefined) served.add(v)
  const slots = sent === null ? null : slotsOf(view, ref, arm, sent)
  const planeText = (text: string | null, headers: unknown, decoded: Iterable<string>) =>
    text === null ? null : [text, JSON.stringify(headers ?? null), ...decoded].join('\n')
  return {
    arm,
    ref,
    slots,
    served,
    leaves: res.kind === 'complete' || res.kind === 'opaque' ? res.leaves : [],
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

/** Every request leaf by position. Cookie values are not leaves: each cookie is one HMAC atom of the sealed identity. */
function slotsOf(
  view: EvidenceView,
  ref: AttestedExchangeRef,
  arm: EnrollmentArm,
  body: string,
): ReadonlyMap<string, string> | null {
  const pairs = view.queryPairs(ref)
  const set = extractWireLeafSet({ body, headers: arm.requestHeaders ?? null })
  if (!pairs.ok || !arm.requestHeaders || set.kind !== 'complete') return null
  const atoms = attested(arm)?.atoms ?? []
  const credentials = new Set(atoms.filter(a => a.carrier === 'header').map(a => a.name))
  const slots: (readonly [string, string])[] = [['method', arm.method.toUpperCase()]]
  const path = arm.pathAndQuery.split('?', 1)[0]!
  path.split('/').forEach((s, i) => slots.push([`path:${i}`, percentDecodedOnce(s)]))
  // A bare `?code` is its own value.
  for (const [k, v] of pairs.value) slots.push([`query:${k}`, v === '' ? k : v])
  for (const a of atoms) if (a.carrier === 'cookie') slots.push([`cookie:${a.name}`, ''])
  for (const l of set.leaves) {
    if (l.format !== 'hdr') slots.push([`body:${l.path}`, isOpaqueLeaf(l) ? l.value : ''])
    else if (l.key !== null && l.key !== 'cookie' && !isVolatileTransportHeader(l.key))
      slots.push([`${credentials.has(l.key) ? 'cred' : 'hdr'}:${l.key}`, l.value])
  }
  const out = new Map(slots)
  return out.size === slots.length && !slots.some(([, v]) => isMaskedWireValue(v)) ? out : null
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
/** The refused controls of the factor: every origin x mechanism pair has at least one (one decoy cited twice is one). */
function controlsOf({ factor, mechanism }: CrossAccountEnrollmentInput): readonly PhasedSession[] {
  const decoy = mechanism.kind === 'ceremony_exchanged' ? mechanism.decoyCeremony : null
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
  const enrolled = [...e.bootstrap.map(at), ...ceremony, me, read]
  const controls = controlsOf(input).map(([phase, c]): ControlRound => {
    const [hops, last] = [c.ceremony.map(at), at(c.privateRead)]
    const session = [...c.bootstrap.map(at), ...hops, last]
    return { phase, ceremony: hops, privateRead: last, session }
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
    ...{ enrollment, me, read, plant, lineage, actor, ceremony, enrolled, controls },
    sessions: [actor, enrolled, ...controls.map(c => c.session)],
    owner: [plant, ...[input.ownerPrivate, input.ownerMe].map(at)],
    peer: [input.peerMe, p.before, p.after].map(at),
    anon: [n.before, n.after, ...input.publicReads].map(at),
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
  // Each session is one jar no other exchange used; a session without a jar sent no cookie.
  const jars = k.sessions.map(xs => [...new Set(xs.map(s => s.arm.jarId))])
  const named = jars.flat().filter(j => j !== null)
  const isolated =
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
    k.lineage.every(x => before(x, m)) &&
    [i.anonPrivate, i.peerPrivate, i.actorPrivate].every(
      b => chain(plant, k.at(b.before), m) && before(read, k.at(b.after)),
    ) &&
    k.controls.every(({ phase, ceremony, privateRead }) =>
      phase === 'pre' ? chain(...ceremony, privateRead, m) : chain(m, ...ceremony, privateRead),
    )
  if (!orderly) return 'cae_order_unproven'
  for (const s of k.all.filter(x => !cited.has(x))) {
    if ([...cited].every(c => before(c, s))) continue
    if (!actors.every(a => before(s, a))) return 'cae_foreign_window_exchange'
    const op = k.view.decodedOperation(s.ref)
    if (!op.ok || !op.value.isReadOperation) return 'foreign_consent_mutation'
  }
  return i.priorRunGrants.length > 0 ? 'cae_prior_run_grant_veto' : null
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
const earlier = (k: Round, x: Sealed, own: readonly Sealed[], v: string): boolean =>
  own.some(y => y.served.has(v) && k.before(y, x))
/** An anonymous reader was served `v` before `x` was sent, by a request that did not itself carry it. */
const isPublic = (k: Round, x: Sealed, v: string): boolean =>
  v === k.input.owner.loginIdentifier ||
  k.input.publicReads
    .map(k.at)
    .some(p => p.served.has(v) && !carries(p.sentText, v) && k.before(p, x))
const isFresh = (k: Round, v: string): boolean =>
  v.length >= FRESH_IDENTIFIER_CHARS &&
  k.mints.get(v)?.some(m => m.entropyBits >= FRESH_IDENTIFIER_BITS) === true
/** A leaf some arm of `xs` was served or sent in a body (a target word is no leaf). */
const holds = (xs: readonly Sealed[], v: string): boolean =>
  xs.some(s => s.served.has(v) || [...(s.slots ?? [])].some(([at, w]) => w === v && isBody(at)))
const isBody = (at: string): boolean => at.startsWith('body:')
const isDigit = (c = ''): boolean => c >= '0' && c <= '9'
const isLetter = (c = ''): boolean => c.toLowerCase() !== c.toUpperCase()
/** Route text: words (`notes`, `apiKeys`) or a version (`v2`) joined by `-`, `_` or `.`; never a number or a code. */
const isRouteWord = (v: string): boolean =>
  ['-', '_', '.']
    .reduce((words, mark) => words.flatMap(w => w.split(mark)), [v])
    .every(w => {
      if (w[0] === 'v' && isDigit(w[1])) return [...w.slice(1)].every(isDigit)
      const capital = (c = ''): boolean => c !== c.toLowerCase()
      return w !== '' && [...w].every((c, n) => isLetter(c) && !(capital(c) && capital(w[n + 1])))
    })
/** A GraphQL document with an inline string or number: a value no variable shows. */
const holdsInlineLiteral = (doc: string): boolean =>
  [...doc].some((c, n, all) => {
    const before = all[n - 1]
    return c === '"' || (isDigit(c) && !(isDigit(before) || isLetter(before) || before === '_'))
  })

/** The first leaf of `x` no allowed source explains. A read an outsider sent too is explained but for its credentials. */
function untraced(k: Round, x: Sealed, own: readonly Sealed[], issued: string | null): Code | null {
  if (x.slots === null) return 'cae_arm_unobserved'
  const outsiders = [k.input.anonPrivate.before, k.input.peerMe].map(k.at)
  const repeated = outsiders.some(p => sameRead(k, p, x))
  const op = k.view.decodedOperation(x.ref)
  const document = op.ok && op.value.transport === 'graphql' ? x.slots.get(GRAPHQL_DOCUMENT) : null
  const traced = (v: string): boolean =>
    v === issued || k.mints.has(v) || isPublic(k, x, v) || earlier(k, x, own, v)
  const personas = k.all.filter(personaOf)
  const isOwner = (s: Sealed): boolean => personaOf(s)?.handle === personaOf(k.plant)?.handle
  const [ofOwner, ofOthers] = [personas.filter(isOwner), personas.filter(s => !isOwner(s))]
  const routeText = (v: string): boolean =>
    v === '' || (isRouteWord(v) && (!holds(ofOwner, v) || holds(ofOthers, v)))
  const explained = (at: string, v: string): boolean => {
    if (v === '' || at === 'method' || traced(v)) return true
    if (repeated && !at.startsWith('cred:')) return true
    if (at.startsWith('path:')) return routeText(v)
    if (document && at === GRAPHQL_DOCUMENT) return !holdsInlineLiteral(v)
    if (document && at === 'body:json:$.operationName') return document.includes(v)
    if (at.startsWith('cred:')) return traced(bareToken(v))
    if (!at.startsWith('hdr:')) return false
    const name = at.slice('hdr:'.length)
    if (name === 'origin' || name === 'referer') {
      const [base, tail] = [v.slice(0, x.arm.origin!.length), v.slice(x.arm.origin!.length)]
      return (
        base === x.arm.origin &&
        (tail === '' || tail[0] === '/') &&
        tail.split('/').every(routeText)
      )
    }
    return isContentNegotiationHeader(name) || name.startsWith('sec-fetch-') || traced(bareToken(v))
  }
  return firstGap([...x.slots], ([at, v]) => {
    const handed = holds(personas, v)
    if (!explained(at, v)) return handed ? 'cross_principal_handoff' : 'argument_untraced'
    // A fresh mint the owner or a peer already handled is their handover, not the actor's own value.
    return handed && isFresh(k, v) ? 'cross_principal_handoff' : null
  })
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
/** A header value without its RFC 9110 auth scheme. */
const bareToken = (v: string): string =>
  credentialValueAtoms([['authorization', v]])?.[0]?.values.at(-1) ?? v
function tokenOf(x: Sealed, name: string): string | null {
  const lower = name.toLowerCase()
  const v = x.slots?.get(`cred:${lower}`) ?? x.slots?.get(`hdr:${lower}`)
  return v === undefined ? null : bareToken(v)
}

/** The new session's credential was born in the login (or is the enrolled factor itself) and nowhere before. */
function credentialGap(k: Round, factor: string): Code | null {
  const { custody, mechanism } = k.input
  const reads = [k.me, k.read]
  const direct = mechanism.kind === 'direct_presented'
  switch (custody.kind) {
    case 'cookie_jar_transition': {
      if (direct) return 'cae_custody_mismatch'
      if (custody.ceremonyCarriedVaultSecret) return 'vault_secret_carried'
      const minted: readonly string[] = custody.mintedCookieHmacs
      const born =
        minted.length > 0 &&
        k.ceremony.some(s => s.leaves.some(l => l.format === 'cookie')) &&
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
 * enrollment, the same key's own output), a slot served to the real session was served to the control's own, and every
 * other slot is equal; so only the factor can have been refused. A shorter login ends refused.
 */
function controlGap(k: Round, c: ControlRound, value: string): Code | null {
  const { factor, mechanism } = k.input
  const [holder, pre] = [factor.kind === 'holder_supplied', c.phase === 'pre']
  const swaps = (v: string, w: string): boolean =>
    !pre && k.mints.has(w) && (holder || sameShape(v, w))
  if (mechanism.kind === 'direct_presented') {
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
  for (const [hop, ctl] of c.ceremony.entries()) {
    const real = k.ceremony[hop]!
    if (!real.slots || !ctl.slots) return 'cae_arm_unobserved'
    if (real.slots.size !== ctl.slots.size) return 'ceremony_slot_parity_mismatch'
    for (const [at, v] of real.slots) {
      const w = ctl.slots.get(at)
      if (w === undefined) return 'ceremony_slot_parity_mismatch'
      presented ||= isFactor(v)
      if (isFactor(v) && !isFactor(w)) {
        if (!swaps(v, w)) return 'control_factor_mismatch'
        swapped = true
      } else if (!k.mints.has(v) || !k.mints.has(w)) {
        const perSession = !isPublic(k, real, v) && earlier(k, real, k.enrolled, v)
        if (perSession ? !earlier(k, ctl, c.session, w) : v !== w)
          return 'ceremony_slot_parity_mismatch'
      }
    }
  }
  const refusal = refused(last) || foldStatus(last.status).kind === 'refused'
  if (pre ? !(whole ? presented : refusal) : !whole || !swapped) return 'control_factor_mismatch'
  return refusal || okReading(last.status) === 'whole_ok' ? null : 'cae_private_control_unsettled'
}

// ===== Reads =====

/** `x` repeats `probe`'s read on every non-credential slot; only a header its own session was served may differ. */
function sameRead(k: Round, probe: Sealed, x: Sealed): boolean {
  const { custody } = k.input
  const token = custody.kind === 'header_token' ? `hdr:${custody.headerName.toLowerCase()}` : null
  const keyed = (s: Sealed) =>
    [...(s.slots ?? [])].filter(
      ([at]) => !at.startsWith('cookie:') && !at.startsWith('cred:') && at !== token,
    )
  const own = (s: Sealed, v: string): boolean =>
    k.sessions.some(xs => xs.includes(s) && earlier(k, s, xs, v))
  const [a, b] = [keyed(probe), new Map(keyed(x))]
  return (
    a.length > 0 &&
    a.length === b.size &&
    a.every(([at, v]) => {
      const w = b.get(at)
      return v === w || (w !== undefined && at.startsWith('hdr:') && own(probe, v) && own(x, w))
    })
  )
}

function readGap(k: Round): Code | null {
  const { lineage, ownerPrivate, ownerMe, peerMe, publicReads, ...i } = k.input
  const single = (s: Sealed): boolean => {
    const op = k.view.decodedOperation(s.ref)
    return op.ok && op.value.isReadOperation && !isBatchOperation(op.value)
  }
  if (![k.me, k.read, ...publicReads.map(k.at)].every(single))
    return 'cae_read_not_single_operation'
  const mes = [ownerMe, peerMe, ...(lineage.kind === 'jar_registered' ? [lineage.actorMe] : [])]
  const brackets = [i.anonPrivate, i.peerPrivate, i.actorPrivate].flatMap(b => [b.before, b.after])
  const reads = [...[ownerPrivate, ...brackets].map(k.at), ...k.controls.map(c => c.privateRead)]
  const bound =
    mes.every(x => sameRead(k, k.me, k.at(x))) && reads.every(s => sameRead(k, k.read, s))
  return bound ? null : 'operation_unbound'
}

/** `s` was served the exact leaf: its position, JSON type and value. */
const holdsLeaf = (s: Sealed, l: WireLeaf): boolean =>
  s.leaves.some(x => JSON.stringify(x) === JSON.stringify(l))

/** The new session's `Me` is B's at every attested leaf that tells callers apart, and names no peer and no actor. */
function identityGap(k: Round): Code | null {
  const { owner, peer, lineage, ownerMe, peerMe } = k.input
  const [mine, theirs, me] = [k.at(ownerMe), k.at(peerMe), k.me]
  if (![mine, theirs, me].every(servedWhole)) return 'session_not_owner'
  const actor = lineage.kind === 'jar_registered' ? [lineage.freshIdentifierMint] : []
  const others = [...peer.attestedIdentifiers, ...actor]
  const ids = owner.attestedIdentifiers.filter(v => !others.includes(v))
  if (ids.some(v => sends(me, v))) return 'me_carries_selector'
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
  const { status, envelope } = k.enrollment
  const accepted =
    outcomeIsRedirect(foldStatus(status)) ||
    (okReading(status) === 'whole_ok' && envelopeReadingAdmits(envelope('operation'), 'credit'))
  if (!accepted) return 'cae_enrollment_refused'
  const factor = factorOf(k)
  if (typeof factor === 'string') return factor
  return (
    readGap(k) ??
    argumentGap(k, input.factor.kind === 'issuer_served' ? factor.value : null) ??
    credentialGap(k, factor.value) ??
    firstGap(k.controls, c => controlGap(k, c, factor.value)) ??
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
