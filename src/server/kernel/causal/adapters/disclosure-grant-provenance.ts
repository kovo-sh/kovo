/**
 * R3-05 (`causal-prior-grant-names-actor`): the cross-tenant `sensitive_disclosure` grant provenance (`layer: kernel`
 * k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). A confirmed cross-tenant disclosure settles only when
 * nothing on the sealed round could have granted the actor the victim's object: the shared M5 + H2 classifier
 * (`causalGrantProvenanceVeto`, values never names) runs over every sealed exchange, exactly as the cross-tenant delta
 * path's run-wide provenance does. An owner write (a group seat, a share) that names a value the server issued to the
 * actor (`GET /api/me -> {"id": ...}`), at any point before the probe, vetoes as `prober_identity_in_window_write`;
 * a value the server volunteered to the actor that an owner exchange also carries vetoes as an unattested link.
 *
 * Principals are sealed bindings ({@link provenancePrincipal}, which `runWideMiss` shares). The cited victim arm is the
 * anchor. No fresh-tenant attestation rides a disclosure request, so the round is always unattested (fail closed). It
 * only ever adds a veto.
 */
import { evaluateObligationTree } from '../../primitives/obligation-core.ts'
import {
  isVolatileTransportHeader,
  repeatsHeaderName,
  unauthenticatedReadCustody,
  type UnauthenticatedReadCustody,
} from '../../support/request-credentials.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import {
  foldSealedOutcome,
  outcomeIsClientRejection,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import type { ThirdTenantControl } from '../cross-tenant-control.ts'
import { disclosureArms, type ReadDisclosureEffect } from '../effects/read-disclosure-effect.ts'
import type { BoundaryDimension } from '../neg-control.ts'
import { OTHER_PRINCIPAL, primitiveMiss, SAME_PRINCIPAL } from './authz-causal-bridge.ts'
import {
  bodyText,
  isCleanClientRejection,
  pathSegments,
  sealedResponseJson,
  type Fail,
} from './authz-causal-bridge-helpers.ts'
import { offWireHandleHop, withDecoded } from './off-wire-handle-hop.ts'

const premiseMiss = (reason: string): Fail =>
  primitiveMiss('causal_premise_unmet', 'premise_chain', reason)

/**
 * The sealer's cited boundary and citation, by the members read here (naming the sealer's own types would close an
 * import cycle: it settles through the cross-tenant bridge, which reads {@link provenancePrincipal}).
 */
type CitedRound =
  | {
      readonly dimension: 'cross_tenant'
      readonly probe: string
      readonly control: ThirdTenantControl<string>
      readonly entitlement: { readonly victim: string }
    }
  | { readonly dimension: Exclude<BoundaryDimension, 'cross_tenant'> }
interface ArmCitation {
  readonly arm: (id: string) => CustodyArm
}

/** Every arm the disclosure proof cites (the boundary's probe, victim and control, the effect's own reads / plant). */
function citedArms(
  b: Extract<CitedRound, { readonly dimension: 'cross_tenant' }>,
  disclosure: ReadDisclosureEffect,
  cite: ArmCitation,
): readonly CustodyArm[] {
  const control =
    b.control.kind === 'canonical_op_denied'
      ? [b.control.ctrl, b.control.peerOwn]
      : [b.control.ctrl]
  return [
    ...[b.probe, b.entitlement.victim, ...control].map(id => cite.arm(id)),
    ...disclosureArms(disclosure),
  ]
}

/** How an arm answered, for the grant provenance: a write, a redirect or an unsealed answer may have acted. */
type ArmAnswer = 'refused' | 'served_read' | 'redirect_read' | 'may_act'
function answerOf(p: FactEvidenceProjection, arm: CustodyArm): ArmAnswer {
  const outcome = foldSealedOutcome(p.view, arm.ref)
  if (outcome.kind === 'unsealed') return 'may_act'
  if (outcomeIsClientRejection(outcome.outcome)) return 'refused'
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || !op.value.isReadOperation || op.value.fidelity.kind === 'opaque') return 'may_act'
  return outcomeIsRedirect(outcome.outcome) ? 'redirect_read' : 'served_read'
}

// @syntactic-regex: wire-grammar RFC 9110 §12.5.1 — standard media ranges a plain read asks for
const PLAIN_MEDIA_RANGES: ReadonlySet<string> = new Set([
  '*/*',
  'application/*',
  'application/json',
  'application/xhtml+xml',
  'application/xml',
  'application/javascript',
  'text/html',
  'text/plain',
  'text/javascript',
  'text/css',
  'image/*',
])
// @syntactic-regex: wire-grammar RFC 9111 §5.2.1 — argument-free request cache directives
const PLAIN_CACHE_DIRECTIVES: ReadonlySet<string> = new Set([
  'no-cache',
  'no-store',
  'max-age=0',
  'must-revalidate',
  'only-if-cached',
  'no-transform',
])
// @syntactic-regex: wire-grammar W3C Fetch Metadata §2 — closed request header enums
const FETCH_ENUMS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['sec-fetch-site', new Set(['cross-site', 'same-origin', 'same-site', 'none'])],
  ['sec-fetch-mode', new Set(['cors', 'navigate', 'no-cors', 'same-origin', 'websocket'])],
  [
    'sec-fetch-dest',
    new Set(
      (
        'audio audioworklet document embed empty fencedframe font frame iframe image json manifest object ' +
        'paintworklet report script serviceworker sharedworker style track video webidentity worker xslt'
      ).split(' '),
    ),
  ],
  ['sec-fetch-user', new Set(['?1'])],
  ['upgrade-insecure-requests', new Set(['1'])],
  ['dnt', new Set(['0', '1'])],
])
const listItems = (value: string): readonly string[] =>
  value.split(',').map(x => x.trim().toLowerCase())
/** RFC 9110 §12.4.2 `qvalue`: 0 to 1 with at most three decimals, so a weight never spells a longer code. */
function isQvalue(w: string): boolean {
  const [int, decimals = '', ...more] = w.split('.')
  const allowed = int === '0' ? '0123456789' : int === '1' ? '0' : null
  return (
    allowed !== null &&
    more.length === 0 &&
    decimals.length <= 3 &&
    [...decimals].every(c => allowed.includes(c))
  )
}
const isPlainMediaRange = (range: string): boolean => {
  const [type = '', weight, ...more] = range.split(';').map(x => x.trim())
  return (
    PLAIN_MEDIA_RANGES.has(type) &&
    more.length === 0 &&
    (weight === undefined || (weight.startsWith('q=') && isQvalue(weight.slice(2))))
  )
}

/**
 * Whether a request header sits in a position any plain read fills with the same few standard values, so it presents
 * nothing. Closed: every other header, whatever its value, may carry a grant. `Cookie` and `Referer` are judged apart.
 */
function isPlainReadHeader(name: string, value: string, origin: string): boolean {
  if (isVolatileTransportHeader(name)) return true
  const plain = value.trim().toLowerCase()
  switch (name) {
    case 'host':
      return plain === new URL(origin).host
    case 'origin':
      return plain === origin
    case 'accept':
      return listItems(value).every(isPlainMediaRange)
    case 'cache-control':
    case 'pragma':
      return listItems(value).every(d => PLAIN_CACHE_DIRECTIVES.has(d))
    default:
      return FETCH_ENUMS.get(name)?.has(plain) === true
  }
}

const HARD_DELIMITERS = '"\'`<> \t\r\n\f'
/** A request target with exactly one reading: no fragment, delimiter, empty / dot segment or encoded separator. */
function isUnambiguousTarget(target: string): boolean {
  if (!target.startsWith('/') || target.includes('//')) return false
  if (
    [...target].some(c => c <= ' ' || c > '~' || '#;\\'.includes(c) || HARD_DELIMITERS.includes(c))
  )
    return false
  const decoded = decodeComponentOrNull(target)
  if (decoded === null) return false
  const count = (text: string, separator: string): number => text.split(separator).length
  if ([...'/\\?#'].some(c => count(decoded, c) !== count(target, c))) return false
  return !pathSegments(target).some(raw => {
    const segment = decodeComponentOrNull(raw)
    return segment === null || segment === '.' || segment === '..'
  })
}

/**
 * Whether the URI reference `text[start, end)` is a whole one: the quote or bracket that opened it closes it (or a
 * fragment does); an unquoted one runs to a hard delimiter, past closing punctuation only. A comma inside a longer
 * target (`"/a,b"` for `/a`) ends nothing, and `</a>` is a closing tag, never a reference to `/a`.
 */
function isWholeReference(text: string, start: number, end: number): boolean {
  const left = text[start - 1]
  if (left !== undefined && left !== '(' && left !== '=' && !HARD_DELIMITERS.includes(left))
    return false
  if (left === '>' || (left === '<' && text[start] === '/')) return false
  const right = text[end]
  if (right === '#') return true
  if (left === '"' || left === "'" || left === '`') return right === left
  if (left === '(') return right === ')'
  let i = end
  while (i < text.length && ',;)}]'.includes(text[i]!)) i += 1
  return i === text.length || HARD_DELIMITERS.includes(text[i]!)
}

/** Whether readable text names exactly `target`, origin-relative or absolute, as one whole URI reference. */
function textNamesTarget(text: string, target: string, origin: string): boolean {
  return [target, origin + target].some(needle => {
    for (let at = text.indexOf(needle); at !== -1; at = text.indexOf(needle, at + 1))
      if (isWholeReference(text, at, at + needle.length)) return true
    return false
  })
}

/** Whether a `Location` / `Link` reference of a response to `from` resolves to exactly `target` on `origin`. */
function resolvesToTarget(ref: string, from: string, target: string, origin: string): boolean {
  const base = origin + from
  if (!URL.canParse(ref, base)) return false
  const u = new URL(ref, base)
  return u.origin === origin && u.pathname + u.search === target
}

/** Every `<reference>` of a sealed `Link` header (RFC 8288 §3). */
const linkReferences = (value: string): readonly string[] =>
  value
    .split('<')
    .slice(1)
    .flatMap(part => (part.includes('>') ? [part.slice(0, part.indexOf('>'))] : []))

/** Whether the sealed answer of `u` literally hands out a target (read once per arm): a redirect only by its headers. */
function emissionsOf(
  p: FactEvidenceProjection,
  u: CustodyArm,
  origin: string,
): (target: string) => boolean {
  const header = (name: string): readonly string[] => {
    const values = p.view.wireHeaders(u.ref, 'response', name)
    return 'kind' in values ? [] : values.map(v => p.view.read(v))
  }
  const locations = header('location')
  const refs = [
    ...(locations.length === 1 ? locations : []),
    ...header('link').flatMap(linkReferences),
  ]
  const body = answerOf(p, u) === 'served_read' ? bodyText(p, u, 'response') : null
  const text = body?.replaceAll('&amp;', '&') ?? ''
  const known = new Map<string, boolean>()
  return target => {
    const emitted =
      known.get(target) ??
      (refs.some(ref => resolvesToTarget(ref, u.fact.pathAndQuery, target, origin)) ||
        textNamesTarget(text, target, origin))
    known.set(target, emitted)
    return emitted
  }
}

/** A signed-out read whose every request position but its target (and `Referer` target) presents nothing. */
interface PlainRead {
  readonly arm: CustodyArm
  readonly custody: Exclude<UnauthenticatedReadCustody, 'credentialed'>
  /** Its request target, then the target its `Referer` names: public only once each is proven so. */
  readonly targets: readonly string[]
}
function plainReadOf(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  origin: string,
  hasProjectedCustody: boolean,
  signedInHmacs: ReadonlySet<string>,
): PlainRead | null {
  const { fact } = arm
  const answer = answerOf(p, arm)
  if (answer !== 'served_read' && answer !== 'redirect_read') return null
  const custody = unauthenticatedReadCustody(fact, hasProjectedCustody)
  if (custody === 'credentialed') return null
  if (fact.wireAuthCustody?.wireCredentialAtoms.some(a => signedInHmacs.has(a.valueHmac)))
    return null
  if (fact.origin !== origin || bodyText(p, arm, 'request') !== '') return null
  if (!fact.hasRecordedRequestPlane || repeatsHeaderName(fact)) return null
  const targets = [fact.pathAndQuery]
  for (const [raw, value] of Object.entries(fact.requestHeaders)) {
    const name = raw.trim().toLowerCase()
    if (name === 'referer') {
      if (!value.trim().startsWith(`${origin}/`)) return null
      targets.push(value.trim().slice(origin.length))
    } else if (
      name === 'cookie' ? custody !== 'guest_bound' : !isPlainReadHeader(name, value, origin)
    )
      return null
  }
  return targets.every(isUnambiguousTarget) ? { arm, custody, targets } : null
}

/**
 * The signed-out served reads anybody could have made: the least fixed point rooted at `GET /`. A read joins only when
 * each request position presents nothing ({@link plainReadOf}) and its exact target was literally handed out by a read
 * already in the set, surely before it. No rule looks at how a value is spelled: an invite link is not public because
 * nobody was publicly shown it, whatever its code looks like (R3-05 P0 cb14f72fc53c, c60-be83cb1ef4).
 *
 * A jar is a session: a visitor who redeemed an invite in it reads members' data while still signed out. So a guest-jar
 * read joins only when every other signed-out hop not surely after it was cleanly refused or is in the set itself (the
 * join may have minted the jar, so no shared cookie value is asked for). A read with no credential carries no such state.
 */
function publicSignedOutReads(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  owner: CustodyArm,
): ReadonlyMap<CustodyArm, PlainRead['custody']> {
  const { origin } = probe.fact
  if (owner.fact.origin !== origin || !URL.canParse(origin)) return new Map()
  const hasProjectedCustody = p.facts.some(f => f.wireAuthCustody !== null)
  const signedInHmacs = new Set<string>(
    p.facts.flatMap(f =>
      f.canonicalActor === null || f.wireAuthCustody === null
        ? []
        : [
            ...f.wireAuthCustody.wireCredentialAtoms.map(a => a.valueHmac),
            ...f.wireAuthCustody.setCookieTransitions.flatMap(t =>
              t.kind === 'minted' ? [t.valueHmac] : [],
            ),
          ],
    ),
  )
  const signedOut = p.facts.filter(f => f.canonicalActor === null).map(p.arm)
  const hasUnsealed = signedOut.includes(null)
  const unrefused = signedOut
    .filter(arm => arm !== null)
    .filter(arm => !isCleanClientRejection(p, arm))
  const reads = unrefused.flatMap(
    arm => plainReadOf(p, arm, origin, hasProjectedCustody, signedInHmacs) ?? [],
  )
  const reachable = new Map<CustodyArm, (target: string) => boolean>()
  const surelyBefore = (x: CustodyArm, y: CustodyArm) => p.view.order(x.ref, y.ref) === 'before'
  const isProven = (target: string, arm: CustodyArm): boolean =>
    target === '/' || [...reachable].some(([u, emits]) => surelyBefore(u, arm) && emits(target))
  const isUntainted = (arm: CustodyArm): boolean =>
    !hasUnsealed &&
    unrefused.every(other => other === arm || surelyBefore(arm, other) || reachable.has(other))
  for (let grew = true; grew;) {
    grew = false
    for (const { arm, custody, targets } of reads) {
      if (reachable.has(arm) || (custody === 'guest_bound' && !isUntainted(arm))) continue
      if (!targets.every(t => isProven(t, arm))) continue
      reachable.set(arm, emissionsOf(p, arm, origin))
      grew = true
    }
  }
  return new Map(
    reads
      .filter(r => reachable.has(r.arm) && answerOf(p, r.arm) === 'served_read')
      .map(r => [r.arm, r.custody]),
  )
}

/**
 * Whose exchange each arm is, for the grant provenance of a round between `probe` (the actor's) and `owner` (the cited
 * victim arm, or the entity's create). In order: the actor's own credential; the cited owner arm; a public read no
 * credential rode (it contradicts no principal, so it is asked before the owner); what the wire does not contradict
 * against the owner, then the actor (an unattributed exchange is never a third party: fail closed); then `public` for a
 * public read in a signed-out visitor's host-stamped guest jar, which by now shares no credential value with either,
 * else `outsider`. Which reads are public: {@link publicSignedOutReads} (never a write, redirect or refusal).
 */
export function provenancePrincipal(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  owner: CustodyArm,
): (arm: CustodyArm) => ProvenanceExchange['principal'] {
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const publicReads = publicSignedOutReads(p, probe, owner)
  return arm => {
    if (arm === probe || holds(SAME_PRINCIPAL, arm, probe)) return 'prober'
    if (arm === owner) return 'owner'
    const custody = publicReads.get(arm)
    if (custody === 'credential_free') return 'public'
    if (!holds(OTHER_PRINCIPAL, arm, owner)) return 'owner'
    if (!holds(OTHER_PRINCIPAL, arm, probe)) return 'prober'
    return custody === 'guest_bound' ? 'public' : 'outsider'
  }
}

/** The veto a confirmed cross-tenant disclosure owes its sealed round (`null`: the wire grants the actor nothing). */
export function disclosureGrantMiss(
  b: CitedRound,
  disclosure: ReadDisclosureEffect,
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  cite: ArmCitation,
): Fail | null {
  if (b.dimension !== 'cross_tenant') return null
  const probe = cite.arm(b.probe)
  const victim = cite.arm(b.entitlement.victim)
  const principal = provenancePrincipal(p, probe, victim)
  const planes = new Map(ledger.map(arm => [arm, sealedResponseJson(p, arm)] as const))
  // A repeated JSON key folds a leaf away (an actor identity value may hide there): the round is unsealable.
  if ([...planes.values()].some(j => j.kind === 'repeated_key'))
    return premiseMiss('causal_prior_grant_unproven:repeated_json_key')
  const byId = new Map(ledger.map(arm => [arm.fact.exchangeId, arm] as const))
  const exchanges = ledger.map((arm): ProvenanceExchange => {
    const op = p.view.decodedOperation(arm.ref)
    const outcome = foldSealedOutcome(p.view, arm.ref)
    const refused = outcome.kind !== 'unsealed' && outcomeIsClientRejection(outcome.outcome)
    const [req, res] = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const json = planes.get(arm)
    return {
      id: arm.fact.exchangeId,
      role: arm === probe ? 'probe' : arm === victim ? 'anchor' : 'timeline',
      scope: 'proof',
      // Both only ever exempt a hop from a veto: never claimed here.
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: principal(arm),
      refused,
      committedWrite: !refused && (!op.ok || !op.value.isReadOperation),
      requestText:
        req === null
          ? null
          : withDecoded([
              arm.fact.pathAndQuery,
              req,
              ...Object.values(arm.fact.requestHeaders),
            ]).join('\n'),
      responseJson: json?.kind === 'json' ? json.root : undefined,
      responseText:
        res === null ? null : [res, ...Object.values(arm.fact.responseHeaders)].join('\n'),
    }
  })
  const before = (x: ProvenanceExchange, y: ProvenanceExchange) =>
    p.view.order(byId.get(x.id)!.ref, byId.get(y.id)!.ref) === 'before'
  // Only the host's own high-entropy secret mint is surely host-issued (a projection differential mints none).
  const hostMinted = new Set(disclosure.kind === 'secret_mint' ? [disclosure.mint.value] : [])
  const veto = causalGrantProvenanceVeto({
    exchanges,
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted,
    // No entity handle path rides a disclosure: no post-probe hop takes the probed-leaf exemption (fail closed).
    probedObjectIds: new Set(),
  })
  if (veto === null) {
    // R3-05 (c60-2ee0219f3b): no value links, yet an uncited poisoning prober hop not surely after the cited victim arm
    // (the disclosure analogue of the delta path's entity create) that presents a handle no sealed response issued and
    // the host never minted may have redeemed an off-wire grant (an emailed invite code): fail closed.
    const cited = new Set(citedArms(b, disclosure, cite).map(arm => arm.fact.exchangeId))
    const hop = offWireHandleHop(p, byId, exchanges, before, hostMinted, { create: victim, cited })
    return hop === null
      ? null
      : premiseMiss('causal_prior_grant_unproven:off_wire_handle_presented')
  }
  const tag =
    veto.kind === 'unsealable' || veto.kind === 'unattested_cross_tenant_link'
      ? 'causal_prior_grant_unproven'
      : 'causal_intervening_grant'
  return premiseMiss(`${tag}:${veto.kind}`)
}
