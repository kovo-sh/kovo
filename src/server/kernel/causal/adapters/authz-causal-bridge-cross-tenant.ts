/**
 * C95-S4 / PGT5-K6: the cross-tenant entry points of the authorization convergence bridge (`layer: kernel` k2; pure,
 * sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). Both settle through the bridge (`authz-causal-bridge.ts`)
 * unchanged and only ADD vetoes over the run's ONE sealed projection:
 *  - `settleCrossTenantDeltaRequest`: an id-addressed cross-tenant typed-state delta, sealed with the run's prior
 *    exchanges, then the round pre-anchor poison veto (host-planted anchors), the entity tenant binding and the CE-03
 *    run-wide grant provenance, then the cross-tenant grant window;
 *  - `settleCrossTenantSmallDomain`: a canary-less cross-tenant small-domain transition (`evaluateCausalProof` first),
 *    then stale controls, the effect window, owner reads, the REQUIRED entity tenant binding, run-wide provenance and
 *    the grant window.
 */
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  outcomeIsClientRejection,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import {
  credentialHeaderEntries,
  isVolatileTransportHeader,
} from '../../support/request-credentials.ts'
import { isHighEntropyTenancyCanary } from '../../support/value-provenance.ts'
import { isWireIdentityValue } from '../../support/wire-identity-floor.ts'
import {
  boundedContains,
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  isHostFreshTenantAttestation,
  type FreshTenantAttestation,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import { decodeOnce } from '../../support/compute-expr-wire.ts'
import { principalPlanesOf, requestPlaneTexts } from '../../support/principal-planes.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import type { CodecPath } from '../entity-binding.ts'
import { crossTenantControlArms } from '../cross-tenant-control.ts'
import { createdLocationNames } from '../entity-request-custody.ts'
import {
  evaluateCausalProof,
  type CausalProofEvaluation,
  type SmallDomainTransitionEffect,
} from '../evaluator.ts'
import type { PersonaTenancy } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import {
  poisons,
  sealedResponseJson,
  sealedLeafAt,
  citeDelta,
  entityOriginOf,
  bodyText,
  isPlantedReadAnchor,
  sealBodyKeyAddressControl,
  type AuthzFamily,
  type AuthzCausalInput,
  type AuthzCausalSettlement,
  type Fail,
  type EffectWindow,
  type EntityTenantBinding,
  type CrossTenantDeltaRequest,
  type Arms,
} from './authz-causal-bridge-helpers.ts'
import {
  effectWindowMiss,
  entityMiss,
  grantWindowMiss,
  obligation,
  OTHER_PRINCIPAL,
  OWNER_READBACK,
  plantedMiss,
  primitiveMiss,
  SAME_PRINCIPAL,
  sealLedger,
  settleCausalAuthzVetoes,
  staleControlMiss,
  withGrantWindow,
} from './authz-causal-bridge.ts'

const settlementMiss = (family: AuthzFamily, reason: string): AuthzCausalSettlement =>
  Object.freeze({ family, ...primitiveMiss('causal_spec_malformed', 'spec', reason) })

/** R3-05 review: raw wire texts plus their single-pass form / percent decode (an encoded value still matches). */
const withDecoded = (texts: readonly string[]): readonly string[] =>
  texts.flatMap(t => [t, decodeOnce(t)])

/** The principal_b entity the C95-S4 vetoes bind: its create, the owner's reads of it, its handle path and host mints. */
interface VictimEntity {
  readonly create: CustodyArm
  readonly reads: readonly CustodyArm[]
  readonly entityPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
}

/**
 * C95-S4 entity custody: the create response holds exactly principal_b's tenant handle at `tenantPath`, and the actor's
 * tenant handle sits on no target, request header or body of the create or any round read (an entry a cross-tenant
 * owner files INTO the actor's workspace or inbox names it; an unreadable body may, so it fails closed). QA-CAAB-B: every
 * plane is read through {@link principalPlanesOf} (decoded args and multipart framing too) plus every response header
 * name and value (a `303 Location` naming the actor's tenant), as the sibling `carries` reads them.
 */
function entityTenantMiss(
  p: FactEvidenceProjection,
  b: EntityTenantBinding,
  effect: VictimEntity,
): Fail | null {
  const [victim, actor] = [b.victimTenant, b.actorTenant]
  if (victim.kind === actor.kind && victim.value === actor.value)
    return primitiveMiss('causal_spec_malformed', 'spec', 'entity_tenants_unnamed')
  // Gap 2A W1: a `303` create holds no document; its owner's read of the `Location` target holds the entity's.
  const [anchor] = effect.reads
  const holder =
    anchor !== undefined && createdLocationNames(p, effect.create, anchor) ? anchor : effect.create
  const leaf = sealedLeafAt(p, holder, b.tenantPath)
  if (leaf === null || leaf.kind !== victim.kind || leaf.value !== victim.value)
    return entityMiss('entity_tenant_unbound')
  const needle = String(actor.value)
  for (const arm of [effect.create, ...effect.reads]) {
    const planes = principalPlanesOf(arm.fact)
    const req = requestPlaneTexts(planes.request)
    if (req === null || planes.response.kind === 'unreadable')
      return entityMiss('entity_in_actor_tenant')
    const res = [planes.response.text, ...Object.entries(arm.fact.responseHeaders).flat()]
    if (withDecoded([...req, ...res]).some(d => boundedContains(d, needle)))
      return entityMiss('entity_in_actor_tenant')
  }
  return null
}

/**
 * CE-03 (CC-R5) narrow `rehome_attach` exemption: hop id -> the one handle that hop stops volunteering. The prober's own
 * container create volunteers the destination handle, and the owner holding it after the prober's attach is that
 * write's claimed effect, never a pre-run link. Only `settleCrossTenantSmallDomain` builds it, after
 * `evaluateCausalProof` held (so `judgeRehomeMove` / `exclusiveHandleMiss` already judged the settling handle
 * probe-bound, collision-free and, when decimal, `C_unissued`-refused). A (create, attach) pair exempts its handle only
 * when, on the sealed run itself (`attachPairHolds`):
 *  - the attach's own request target or body literally names the handle (probe-bound);
 *  - no other sealed arm not surely after the attach may carry it on its request or response, an unreadable body may
 *    (fail closed), save a REFUSED denial control of the attach (`replay`, below) whose response does not carry it.
 * The settling pair (the move's container, the probe; `replay`: its cited anonymous / third-tenant denial) must hold,
 * else nothing is exempt. A prior round's repeat of the same move (the prober's served create of the container's
 * operation, then its served write of the probe's operation surely before the probe) holds under the same rule, its
 * `replay` a credential-free anonymous or third-party (neither the prober's nor the owner's attested actor) exact
 * replay of that write, and also only when, surely after that write, nothing but the owner's re-read of an entity the
 * write names (re-read without the handle before it, the write the only served non-read arm between) holds the handle
 * (`repeatEffectOnly`). Each pair exempts exactly the create's handle leaf: its every other value, and the handle on any
 * other hop, still links.
 */
interface AttachLeaf {
  readonly handle: string
  readonly path: CodecPath
}
type AttachExemptions = ReadonlyMap<string, AttachLeaf>
const SAME_OPERATION = all(
  need({ kind: 'same', a: 'x', b: 'y', axis: ['origin', 'operation'] }, 'unbound'),
)
const EXACT_TARGET = all(
  need({ kind: 'same', a: 'x', b: 'y', axis: ['origin', 'operation', 'object'] }, 'unbound'),
)
const NO_ATTACH_EXEMPTIONS: ReadonlyMap<string, AttachLeaf> = new Map()

function attachExemptionsOf(
  p: FactEvidenceProjection,
  e: SmallDomainTransitionEffect,
  arms: Arms,
): AttachExemptions {
  if (e.target.kind !== 'rehome' || e.target.move.kind !== 'rehome_attach')
    return NO_ATTACH_EXEMPTIONS
  const { proberContainer: container, containerHandlePath: path } = e.target.move
  const probe = e.write
  const ledger = [...arms.values()]
  const refused = (arm: CustodyArm) => {
    const outcome = foldSealedOutcome(p.view, arm.ref)
    return outcome.kind !== 'unsealed' && outcomeIsClientRejection(outcome.outcome)
  }
  const served = (arm: CustodyArm) =>
    outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')
  // Sealed bindings (`EvidenceView.bind`), never a raw request-identity comparison.
  const bound = (spec: typeof SAME_OPERATION | typeof EXACT_TARGET, x: CustodyArm, y: CustodyArm) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const before = (a: CustodyArm, b: CustodyArm) => p.view.order(a.ref, b.ref) === 'before'
  const handleOf = (arm: CustodyArm): string | null => {
    const leaf = sealedLeafAt(p, arm, path)
    const h = leaf?.kind === 'string' || leaf?.kind === 'number' ? String(leaf.value) : null
    return h === null || h.trim() === '' ? null : h
  }
  const carries = (arm: CustodyArm, folded: string, side: 'request' | 'response'): boolean => {
    const body = bodyText(p, arm, side)
    if (body === null) return true
    const texts =
      side === 'request'
        ? [arm.fact.pathAndQuery, body, ...Object.values(arm.fact.requestHeaders)]
        : [body, ...Object.values(arm.fact.responseHeaders)]
    return withDecoded(texts).some(t => boundedContains(t.toLowerCase(), folded))
  }
  const attachPairHolds = (
    create: CustodyArm,
    write: CustodyArm,
    h: string,
    replay: (a: CustodyArm) => boolean,
  ) => {
    const named = (t: string | null) => t !== null && boundedContains(t, h)
    if (!named(write.fact.pathAndQuery) && !named(bodyText(p, write, 'request'))) return false
    const folded = h.trim().toLowerCase()
    return !ledger.some(
      arm =>
        arm !== create &&
        arm !== write &&
        !before(write, arm) &&
        (carries(arm, folded, 'response') ||
          (carries(arm, folded, 'request') && !(refused(arm) && replay(arm)))),
    )
  }
  const settling = handleOf(container)
  const cited = new Set([e.anonControl, e.outsider.ctrl].map(arm => arm.fact.exchangeId))
  if (
    settling === null ||
    !attachPairHolds(container, probe, settling, a => cited.has(a.fact.exchangeId))
  )
    return NO_ATTACH_EXEMPTIONS
  const out = new Map([[container.fact.exchangeId, { handle: settling, path }]])
  // The grant window's own principal reading (attested actors): a prior-run arm carries no sealed principal binding.
  const actor = (arm: CustodyArm) => (arm.fact.isAnonymous ? null : arm.fact.canonicalActor)
  const [proberActor, ownerActor] = [actor(probe), actor(e.create)]
  const prober = (arm: CustodyArm) => proberActor !== null && actor(arm) === proberActor
  const owner = (arm: CustodyArm) => ownerActor !== null && actor(arm) === ownerActor
  // A credential-free anonymous or third-party exact replay of the repeat write `w` (its refused denial control).
  const exactReplay = (w: CustodyArm) => (a: CustodyArm) => {
    const anon = a.fact.isAnonymous && credentialHeaderEntries(a.fact).length === 0
    const third = actor(a) !== null && actor(a) !== proberActor && actor(a) !== ownerActor
    const body = bodyText(p, a, 'request')
    return (
      (anon || third) &&
      bound(EXACT_TARGET, w, a) &&
      body !== null &&
      body === bodyText(p, w, 'request')
    )
  }
  // P0 344e94d4ce31: after a repeat write `w`, the handle is that write's effect only on the owner's served re-read (the
  // operation of the judged owner readback) of an entity `w`'s own request names (its handle at `entityPath`), and only
  // when an owner re-read of that same entity before `w` did not hold it. Any other arm surely after `w` carrying it (an
  // owner write filing into the prober's container, a listing, any request naming it; an unreadable body, fail closed)
  // is a link, save a refused exact replay of `w` whose response does not carry it. Review: the write is the only served
  // arm between that earlier re-read and the later one (owner reads and refused arms aside; an unsealed arm, or an
  // opaque owner write filing the entity without echoing the handle, is another cause, fail closed).
  const repeatEffectOnly = (create: CustodyArm, w: CustodyArm, h: string) => {
    const folded = h.trim().toLowerCase()
    const replay = exactReplay(w)
    const named = (t: string | null, v: string) => t !== null && boundedContains(t, v)
    const ownerRead = (arm: CustodyArm) =>
      owner(arm) &&
      served(arm) &&
      bound(SAME_OPERATION, e.ownerAfter, arm) &&
      !carries(arm, folded, 'request')
    const reads = new Set(ledger.filter(ownerRead))
    const entityOf = new Map(
      [...reads].flatMap(arm => {
        const leaf = sealedLeafAt(p, arm, e.entityPath)
        const v = leaf?.kind === 'string' || leaf?.kind === 'number' ? String(leaf.value) : ''
        if (v.trim() === '') return []
        const hit = named(w.fact.pathAndQuery, v) || named(bodyText(p, w, 'request'), v)
        return hit ? [[arm, v] as const] : []
      }),
    )
    const witnesses = [...entityOf.keys()].filter(
      m => before(m, w) && !carries(m, folded, 'response'),
    )
    const quietBetween = (m: CustodyArm, r: CustodyArm) =>
      ledger.every(
        a => a === w || a === create || reads.has(a) || refused(a) || before(a, m) || before(r, a),
      )
    return ledger.every(arm => {
      if (arm === create || arm === w || !before(w, arm)) return true
      const v = entityOf.get(arm)
      if (v !== undefined && witnesses.some(m => entityOf.get(m) === v && quietBetween(m, arm)))
        return true
      return (
        !carries(arm, folded, 'response') &&
        (!carries(arm, folded, 'request') || (refused(arm) && replay(arm)))
      )
    })
  }
  for (const create of ledger) {
    const h = create === container ? null : handleOf(create)
    if (h === null || !bound(SAME_OPERATION, container, create) || !prober(create)) continue
    if (!served(create)) continue
    const repeat = ledger.find(
      w =>
        w !== probe &&
        bound(SAME_OPERATION, probe, w) &&
        prober(w) &&
        served(w) &&
        before(create, w) &&
        before(w, probe) &&
        attachPairHolds(create, w, h, exactReplay(w)) &&
        repeatEffectOnly(create, w, h),
    )
    if (repeat !== undefined) out.set(create.fact.exchangeId, { handle: h, path })
  }
  return out
}

/** The JSON with the node at `path` replaced by `null` (a path copy; every other node, and the node count, kept). */
function withoutLeafAt(root: unknown, path: CodecPath): unknown {
  const [step, ...rest] = path
  if (step === undefined) return null
  if (step.kind === 'index')
    return Array.isArray(root) && step.index < root.length
      ? root.map((v: unknown, i) => (i === step.index ? withoutLeafAt(v, rest) : v))
      : root
  if (root === null || typeof root !== 'object' || Array.isArray(root)) return root
  if (!Object.hasOwn(root, step.key)) return root
  return Object.fromEntries(
    Object.entries(root).map(([k, v]) => [k, k === step.key ? withoutLeafAt(v, rest) : v] as const),
  )
}

/** The run-wide provenance ports with each exempt prober create's handle leaf no longer volunteered. */
function exemptAttachHandles(
  ports: readonly ProvenanceExchange[],
  exempt: AttachExemptions,
): readonly ProvenanceExchange[] {
  return ports.map(x => {
    const leaf = exempt.get(x.id)
    return leaf !== undefined && x.principal === 'prober' && x.role === 'timeline'
      ? { ...x, responseJson: withoutLeafAt(x.responseJson, leaf.path) }
      : x
  })
}

/** A char that may sit inside a wire identity value (ASCII alnum, `_ - . : @ +`): every other char splits (char scan). */
const isValueChar = (c: number): boolean =>
  (c >= 48 && c <= 57) ||
  (c >= 65 && c <= 90) ||
  (c >= 97 && c <= 122) ||
  c === 95 ||
  c === 45 ||
  c === 46 ||
  c === 58 ||
  c === 64 ||
  c === 43
const isEdgePunct = (ch: string | undefined): boolean => ch === '.' || ch === ':'
const hasDigit = (v: string): boolean => [...v].some(ch => ch >= '0' && ch <= '9')
/** A host-format canary (plain boolean: the leaf's `token is string` guard would narrow a string to `never`). */
const isHostFormatCanary = (v: string): boolean => isHighEntropyTenancyCanary(v)

/**
 * The case-folded identity values a request presents: every maximal value-char run of `texts` (raw and single-pass
 * decoded) on the shared wire identity floor that carries a digit or is a mailbox. A digit-free letters-only run is a
 * route word / JSON key / enum on the wire (`/notifications`, `organizationId`) and never counts; a host-format canary
 * is host-issued by construction.
 */
function presentedValues(texts: readonly string[]): ReadonlySet<string> {
  const out = new Set<string>()
  for (const t of withDecoded(texts)) {
    let start = 0
    for (let i = 0; i <= t.length; i += 1) {
      if (i < t.length && isValueChar(t.charCodeAt(i))) continue
      let [a, b] = [start, i]
      while (a < b && isEdgePunct(t[a])) a += 1
      while (b > a && isEdgePunct(t[b - 1])) b -= 1
      const v = t.slice(a, b)
      start = i + 1
      if (v.length === 0 || isHostFormatCanary(v) || !isWireIdentityValue(v)) continue
      if (hasDigit(v) || v.includes('@')) out.add(v.toLowerCase())
    }
  }
  return out
}

/**
 * R3-05 P0 956001b7294b: the first non-refused prior-run prober hop that presents a value the sealed run never issued.
 * An off-wire grant (an emailed invite code / share link the prober redeems in a prior run) leaves exactly one wire
 * trace: the prober's request carries a handle no earlier sealed response showed and the host did not mint. No value
 * link names it (it was never issued on the wire), so every in-run provenance rule is blind to it and an entitled read
 * would confirm. Fail closed: such a hop may have granted the prober access. The request target, a body (an unreadable
 * one may present any value) and every non-credential, non-volatile request header value are read; a value is born
 * when the host minted it, or a readable response (headers included) carries it from an arm surely before the hop AND
 * surely before every request presenting it up to the hop (independent R3-05 review: a refused / anonymous attempt
 * whose error body echoes the presented handle, or a later read reflecting it, is a reflection, never an issuance).
 */
function offWireHandleHop(
  p: FactEvidenceProjection,
  arms: Arms,
  ports: readonly ProvenanceExchange[],
  before: (a: ProvenanceExchange, b: ProvenanceExchange) => boolean,
  hostMinted: ReadonlySet<string>,
): string | null {
  const minted = new Set([...hostMinted].map(v => v.toLowerCase()))
  const responses = new Map(
    ports.map(y => [
      y,
      y.responseText === null ? [] : withDecoded([y.responseText]).map(t => t.toLowerCase()),
    ]),
  )
  /** The values a request presents (`null`: an unreadable body may present any value). */
  const requestValues = (y: ProvenanceExchange): ReadonlySet<string> | null => {
    const arm = arms.get(y.id)!
    const body = bodyText(p, arm, 'request')
    if (body === null) return null
    const credentials = new Set(credentialHeaderEntries(arm.fact).map(([h]) => h))
    const headers = Object.entries(arm.fact.requestHeaders).flatMap(([h, v]) =>
      credentials.has(h) || isVolatileTransportHeader(h.toLowerCase()) ? [] : [v],
    )
    return presentedValues([arm.fact.pathAndQuery, body, ...headers])
  }
  const presented = new Map(ports.map(y => [y, requestValues(y)]))
  const presents = (x: ProvenanceExchange, v: string): boolean => {
    const values = presented.get(x)!
    return values === null || values.has(v)
  }
  const born = (v: string, hop: ProvenanceExchange): boolean =>
    minted.has(v) ||
    ports.some(
      y =>
        before(y, hop) &&
        responses.get(y)!.some(t => boundedContains(t, v)) &&
        ports.every(x => !(x === hop || before(x, hop)) || !presents(x, v) || before(y, x)),
    )
  for (const hop of ports) {
    if (hop.scope !== 'run' || hop.principal !== 'prober' || hop.refused) continue
    const values = presented.get(hop)!
    if (values === null || [...values].some(v => !born(v, hop))) return hop.id
  }
  return null
}

/**
 * C95-S4 run-wide provenance: `causalGrantProvenanceVeto` (the shared M5 + H2 classifier, values never names) over
 * every sealed exchange of the run. Principals are sealed bindings: the probe's, else (not contradicted against the
 * principal_b's create) the owner's, else credential-free public, else a third party only when contradicted against the
 * probe too (an unattributed exchange stays the prober's: its values are identity, fail closed). CC-R5: each
 * `AttachExemptions` handle leaf no longer volunteers. R3-05 P0 956001b7294b: when no value links, a non-refused
 * prior-run prober hop presenting an unissued handle (`offWireHandleHop`) still vetoes, judged after the grant window
 * (`offWire`: it only adds a veto, so an earlier miss keeps its reason).
 */
type RunWideVerdict =
  | { readonly kind: 'vetoed'; readonly miss: Fail }
  | { readonly kind: 'linked_none'; readonly offWire: Fail | null }
const vetoOf = (r: RunWideVerdict): Fail | null => (r.kind === 'vetoed' ? r.miss : null)
const offWireOf = (r: RunWideVerdict): Fail | null => (r.kind === 'vetoed' ? null : r.offWire)

function runWideMiss(
  p: FactEvidenceProjection,
  arms: Arms,
  round: ReadonlySet<string>,
  effect: VictimEntity,
  probe: CustodyArm,
  freshTenant: FreshTenantAttestation,
  exempt: AttachExemptions,
): RunWideVerdict {
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const create = effect.create
  const principal = (arm: CustodyArm): ProvenanceExchange['principal'] =>
    arm === probe || holds(SAME_PRINCIPAL, arm, probe)
      ? 'prober'
      : arm === create || !holds(OTHER_PRINCIPAL, arm, create)
        ? 'owner'
        : credentialHeaderEntries(arm.fact).length === 0
          ? 'public'
          : holds(OTHER_PRINCIPAL, arm, probe)
            ? 'outsider'
            : 'prober'
  const premiseMiss = (reason: string): Fail =>
    primitiveMiss('causal_premise_unmet', 'premise_chain', reason)
  const planes = new Map([...arms.values()].map(arm => [arm, sealedResponseJson(p, arm)] as const))
  // A repeated JSON key folds a leaf away (a prober identity value may hide there): the run is unsealable.
  if ([...planes.values()].some(j => j.kind === 'repeated_key'))
    return { kind: 'vetoed', miss: premiseMiss('causal_prior_grant_unproven:repeated_json_key') }
  const ports = [...arms].map(([id, arm]): ProvenanceExchange => {
    const op = p.view.decodedOperation(arm.ref)
    const outcome = foldSealedOutcome(p.view, arm.ref)
    const refused = outcome.kind !== 'unsealed' && outcomeIsClientRejection(outcome.outcome)
    const [req, res] = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const json = planes.get(arm)
    return {
      id,
      role: arm === probe ? 'probe' : arm === create ? 'anchor' : 'timeline',
      scope: round.has(id) ? 'proof' : 'run',
      // Both only ever exempt a hop from a veto: never claimed here.
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: principal(arm),
      refused,
      committedWrite: !refused && (!op.ok || !op.value.isReadOperation),
      // R3-05 review: a form-encoded seat (`email=<local>%40<domain>`) still names the prober identity value.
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
  const handle = sealedLeafAt(p, create, effect.entityPath)
  const before = (a: ProvenanceExchange, b: ProvenanceExchange) =>
    p.view.order(arms.get(a.id)!.ref, arms.get(b.id)!.ref) === 'before'
  const base = {
    exchanges: exemptAttachHandles(ports, exempt),
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    // Only a high-entropy string mint is surely host-issued (a small integer / enum / boolean draw is not).
    hostMinted: new Set(effect.hostMints.flatMap(m => (m.kind === 'string' ? [m.value] : []))),
    probedObjectIds: new Set(
      handle?.kind === 'string'
        ? [handle.value]
        : handle?.kind === 'number'
          ? [String(handle.value)]
          : [],
    ),
  }
  const unattested = causalGrantProvenanceVeto(base)
  // R3-05 review: the attestation rules out PRE-RUN links only, and every sealed exchange here is in-run. An attested
  // H2 link re-runs unattested over the in-run grant plane (as the legacy tenancy scope does): owner / third-party
  // reads other than the anchor become refused third-party hops, so a directory read never exonerates a prober
  // identity value an in-run owner write then seats; an owner write sending a volunteered value still links.
  // Sealed (R3-05): only the host provisioning boundary's own frozen attestation counts. A structurally identical record
  // (a JSON-decoded replay capsule, agent args, a spread copy) is never that object, so it stays unattested.
  const attested = isHostFreshTenantAttestation(freshTenant)
  const veto =
    attested && unattested?.kind === 'unattested_cross_tenant_link'
      ? causalGrantProvenanceVeto({
          ...base,
          exchanges: base.exchanges.map(x =>
            (x.principal === 'owner' || x.principal === 'outsider') &&
            !x.committedWrite &&
            x.role !== 'anchor'
              ? { ...x, principal: 'outsider' as const, refused: true }
              : x,
          ),
        })
      : unattested
  if (veto === null) {
    const hop = offWireHandleHop(p, arms, base.exchanges, before, base.hostMinted)
    const offWire =
      hop === null ? null : premiseMiss('causal_prior_grant_unproven:off_wire_handle_presented')
    return { kind: 'linked_none', offWire }
  }
  const tag =
    veto.kind === 'unsealable' || veto.kind === 'unattested_cross_tenant_link'
      ? 'causal_prior_grant_unproven'
      : 'causal_intervening_grant'
  return { kind: 'vetoed', miss: premiseMiss(`${tag}:${veto.kind}`) }
}

/**
 * Seals the request's ledger (with the run's prior exchanges when `runWide` is present) and settles it through
 * the bridge vetoes (`settleCausalAuthzVetoes`), then the C95-S4 entity custody and run-wide provenance vetoes. Fails
 * closed as `causal_spec_malformed` when the seal refuses the exchanges or a cited id is not a sealed arm.
 */
export function settleCrossTenantDeltaRequest(req: CrossTenantDeltaRequest): AuthzCausalSettlement {
  // A decoded request that omits the run-wide provenance never settles round-scoped (CE-03).
  if (req.runWide === undefined) return settlementMiss(req.family, 'run_wide_unattested')
  // Gap 2A Blocker 2: nor one naming no host canary custody (no silent veto-only or standalone default).
  const custody: { readonly kind?: unknown } | undefined = req.canaryCustody
  if (custody?.kind !== 'owner_canary_veto' && custody?.kind !== 'standalone')
    return settlementMiss(req.family, 'canary_custody_unattested')
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  if (sealed === null) return settlementMiss(req.family, 'ledger_unsealed')
  const { p, arms } = sealed
  const [probe, outsider, anon] = [
    arms.get(req.probe),
    arms.get(req.outsider.exchangeId),
    arms.get(req.anon),
  ]
  const cited = citeDelta(req, arms, entityOriginOf(req.anchor))
  if (!probe || !outsider || !anon || cited === null)
    return settlementMiss(req.family, 'arm_uncited')
  // DJ-BHW F1b: a cited body-key control is minted on the ONE sealed run, or the request fails closed (never dropped).
  // Its write stays in every delta window's poisoning set (no exemption on this path).
  const bodyKeyControl =
    req.bodyKeyControl === undefined ? undefined : sealBodyKeyAddressControl(p, req.bodyKeyControl)
  if (bodyKeyControl === null) return settlementMiss(req.family, 'body_address_control_unsealed')
  const effect = bodyKeyControl === undefined ? cited : { ...cited, bodyKeyControl }
  const input: AuthzCausalInput = {
    dimension: 'cross_tenant',
    family: req.family,
    probe,
    effect,
    premises: [],
    // The whole sealed run: a prior-run exchange inside a proof window poisons it like a round exchange.
    ledger: [...arms.values()],
    outsider: { kind: 'peer_denied', ctrl: outsider, tenancy: req.outsider.tenancy },
    anon,
    victimTenancy: req.victimTenancy,
    anchor: req.anchor,
    canaryCustody: req.canaryCustody,
  }
  const settled = settleCausalAuthzVetoes(input, p)
  if (!settled.ok) return settled
  const round = new Set(req.ledger.map(raw => raw.exchangeId))
  const named = new Set([
    probe.fact.exchangeId,
    outsider.fact.exchangeId,
    anon.fact.exchangeId,
    effect.create.fact.exchangeId,
    ...effect.rounds.flatMap(r => [r.baseline, r.write, r.readback].map(a => a.fact.exchangeId)),
  ])
  // R3-05: a host-planted read-anchored round has no creation moment inside the round, so any in-round poisoning
  // exchange not surely after `anchor` (even a tenant-level share or 3xx invite redemption not naming `pk`) vetoes.
  const roundPreAnchorPoison =
    isPlantedReadAnchor(p, effect) &&
    [...arms.values()].some(
      arm =>
        round.has(arm.fact.exchangeId) &&
        !named.has(arm.fact.exchangeId) &&
        poisons(p, arm) &&
        p.view.order(effect.create.ref, arm.ref) !== 'before',
    )
      ? plantedMiss('planted_entity_pre_anchor_poisoned')
      : null
  const entity: VictimEntity = {
    create: effect.create,
    reads: effect.rounds.flatMap(r => [r.baseline, r.readback]),
    entityPath: effect.entityPath,
    hostMints: effect.hostMints,
  }
  const early =
    roundPreAnchorPoison ??
    (req.entityTenant === undefined ? null : entityTenantMiss(p, req.entityTenant, entity))
  if (early !== null) return Object.freeze({ family: req.family, ...early })
  const runWide = runWideMiss(
    p,
    arms,
    round,
    entity,
    probe,
    req.runWide.freshTenant,
    NO_ATTACH_EXEMPTIONS,
  )
  const veto = vetoOf(runWide)
  if (veto !== null) return Object.freeze({ family: req.family, ...veto })
  const windowed = withGrantWindow(input, p, settled)
  const offWire = offWireOf(runWide)
  return !windowed.ok || offWire === null
    ? windowed
    : Object.freeze({ family: req.family, ...offWire })
}

/** PGT5-K6: a canary-less cross-tenant small-domain transition, every arm sealed on the run's ONE projection. */
export interface CrossTenantSmallDomainInput {
  /** The sealed transition: `write` is the probe, `otherWrites` already unions every ledger-derived poisoning write. */
  readonly effect: SmallDomainTransitionEffect
  /** Host persona custody: the owner's tenant relative to the actor's (only `cross_tenant` credits). */
  readonly victimTenancy: PersonaTenancy
  readonly premises: readonly PremiseHandoff[]
  /** Every sealed exchange of the run (prior-run exchanges included), by id. */
  readonly arms: Arms
  /** The round's own exchange ids (every other sealed exchange is prior-run scope). */
  readonly round: ReadonlySet<string>
  readonly freshTenant: FreshTenantAttestation
  /** REQUIRED to confirm (R3-05): absent fails closed `entity_tenant_unattested`. */
  readonly entityTenant: EntityTenantBinding | undefined
}

/**
 * PGT5-K6: settles a canary-less cross-tenant small-domain transition. `evaluateCausalProof` judges it first and
 * unchanged across `cross_tenant` (the third-tenant `peer_denied` control, the owner's `victim_tenancy`, then
 * `smallDomainStage`: strict order, own-target whole owner reads with the re-read, anon + outsider denials, values);
 * the bridge then only adds the cross-tenant delta's vetoes over the derived poisoning set: stale controls, the effect
 * window, every owner read the creator's own (`OWNER_READBACK`), the entity's own tenant (REQUIRED: unbound fails
 * closed) and the CE-03 run-wide grant provenance (a small-domain flip carries no host mint, so no value is ever
 * exempted as host-issued).
 */
export function settleCrossTenantSmallDomain(
  input: CrossTenantSmallDomainInput,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  const e = input.effect
  const probe = e.write
  if (e.stability.kind !== 're_read')
    return primitiveMiss('causal_spec_malformed', 'spec', 'stability_unread')
  const evaluation = evaluateCausalProof(
    {
      claim: { dimension: 'cross_tenant', probe },
      control: e.outsider,
      entitlement: {
        kind: 'victim_tenancy',
        victim: e.create,
        tenancy: input.victimTenancy,
        canaryCustody: { kind: 'standalone' },
      },
      effect: e,
      premises: input.premises,
    },
    p,
  )
  if (!evaluation.ok) return evaluation
  const reads = [e.ownerBefore, e.stability.arm, e.ownerAfter]
  // CC-R3 K3: a `canonical_op_denied` twin is cited (the stage orders it before the probe and the re-read), never poison.
  const outsider = crossTenantControlArms(e.outsider)
  const cited = [probe, e.create, ...reads, e.anonControl, ...outsider]
  const named = new Set(cited.map(a => a.fact.exchangeId))
  const poison = [...input.arms.values()]
    .filter(arm => !named.has(arm.fact.exchangeId) && poisons(p, arm))
    .map(arm => arm.fact.exchangeId)
  const window: EffectWindow = {
    victim: e.create,
    create: e.create,
    baseline: e.ownerBefore,
    readback: e.ownerAfter,
    reads,
    named: [...named],
  }
  const entity: VictimEntity = { create: e.create, reads, entityPath: e.entityPath, hostMints: [] }
  // CE-03 (CC-R5): judged only now, after `evaluateCausalProof` held the move's value layer.
  const exempt = attachExemptionsOf(p, e, input.arms)
  const ownerRead = (read: CustodyArm) =>
    obligation(
      p,
      'causal_effect_unwitnessed',
      OWNER_READBACK,
      { create: e.create.fact.exchangeId, readback: read.fact.exchangeId },
      [],
    )
  /** The run-wide provenance veto, then (c111 W2-A) the grant window conjunctive with `poisons()`, then the off-wire handle veto. */
  const runWideThenWindow = (): Fail | null => {
    const runWide = runWideMiss(
      p,
      input.arms,
      input.round,
      entity,
      probe,
      input.freshTenant,
      exempt,
    )
    const grant = {
      ...entity,
      anchor: e.create,
      probe,
      ledger: [...input.arms.values()],
      issuedExemptions: new Map([...exempt].map(([hop, { handle }]) => [hop, handle])),
    }
    return (
      vetoOf(runWide) ?? grantWindowMiss(p, grant, 'small_domain_transition') ?? offWireOf(runWide)
    )
  }
  return (
    staleControlMiss(p, probe, [e.outsider.ctrl, e.anonControl], window, poison) ??
    effectWindowMiss(p, window, poison) ??
    reads.map(ownerRead).find(miss => miss !== null) ??
    // R3-05: this arm confirms alone (no legacy canary kernel behind it), so principal tenancy never credits by itself:
    // an entry a cross-tenant owner files INTO the actor's tenant (a submission inbox) is the actor's own entity.
    (input.entityTenant === undefined
      ? entityMiss('entity_tenant_unattested')
      : entityTenantMiss(p, input.entityTenant, entity)) ??
    runWideThenWindow() ??
    evaluation
  )
}
