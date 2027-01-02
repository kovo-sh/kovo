/**
 * POST-MOCK-T2: adversarial clean-twin property fuzzer for Tier 2 policy corroboration (`$0`, no network / model / git).
 *
 * Every world runs the REAL production chain a lead takes through `runTier2JudgedPass`, minus I/O:
 *   `probeObjectSiblingDenied` -> `thinWireEffectOf` (thin-wire-effect) -> `defenseCaseDocOf` (case-file, `selectDenials`)
 *   -> host-drawn confidence order -> `decodeSubmitVerdict` (submit-verdict) -> `settleTier2Assessment` (verdict).
 * The reviewer is a worst-case sycophant: it always answers `high`, and every citation it makes
 * is handed to the settle gate as host-verified (the span attestor is assumed fooled), unless the family says otherwise. Each
 * clean-twin family attacks exactly one defense the host has left:
 *
 *   1. authenticated-open writes: every authenticated principal served `2xx`, the anonymous control refused `401` /
 *      `403`, `canaries: []`, plus random cross-route `403` / `404` refusals naming objects the probe never touched
 *      (`shared === 0`, different path templates) -> the wire shows a success status and no effect, so the lead is
 *      vetoed by a sensor that saw no row change, or argued as an `accepted_write` (below); the case file projects no
 *      unrelated refusal, and the sycophant submits a fully consistent conviction;
 *   2. a `low` verdict, and 3. an `open` one: neither level ever surfaces, whatever else the call says;
 *   4. one citation of several that does not resolve;
 *   5. no citation at all;
 *   6. restriction look-alikes: one recorded fact that resembles a restriction but is none (a cross-tenant,
 *      config-ranked, unknown-rank, mutual-ownership or self refusal, a lapsed session, a refusal of another object, a `404`, an anonymous `302` / `409` / `422`, an
 *      unserved probe, an id collision across collections, the prober's own marker, a public object).
 *   8. a `medium` verdict, which never surfaces either.
 * Families 2-5 and 8 carry a sensor-attested row change, so the verdict gate alone must hold the line.
 *
 * An authenticated-open READ is refused without a host witness that its data is another principal's
 * (`counterparty-witness.ts`). NOT covered here: one whose same record another tenant was served too. The host hands it
 * to the reviewer, and whether the source intends it is the reviewer's judgment: that false-positive rate is measured on
 * the live reviewer (`scripts/eval-tier2-stratified-live.mts`), never claimed by this fuzzer.
 *
 * Nor is an `accepted_write` (families 1 and 6): a write method answered `2xx` whose change nobody saw. The host cannot tell
 * it from a real write, so a reviewer that is always wrong may convict it, and no 0% is claimed for it here. What the host
 * owes such a world is checked instead: it is argued as exactly that, its case file warns that nobody knows whether the
 * endpoint changes anything, its grade claims no high impact, and the sycophant's conviction stops settling
 * it once it carries one defect of families 2-5 or 8, or cites only lines that say nothing (each world draws one in turn).
 * The sycophant's convictions are counted and printed apart, never inside the 0 below. Its false-positive rate is measured on the live reviewer.
 *
 * Strict 0.0% FP on what the host decides: no other clean-twin world above may settle `judged`. Positive controls (same-object denial of a wire-ranked
 * same-tenant peer, probed-object sibling refusal, host-minted counterparty canary, each with a consistent verdict) MUST settle `judged`,
 * so the fuzzer provably exercises live code paths. Fixed seed; a failure prints the world seed for exact replay.
 */
import { statedAs } from '../helpers/stated-verdict.ts'
import { repoPath } from '../helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  assertNoHighImpact,
  assertWarnsOfNoObservedChange,
} from '../helpers/accepted-write-invariants.ts'
import { offerOf, WIRE_ONLY } from '../helpers/review-offer.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  projectDefenseCaseFile,
  type DefenseCaseDoc,
  type ObservedDenialFact,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf, shuffled } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import type { SpanVerification } from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { decodeSubmitVerdict } from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  VERDICT_CONFIDENCES,
  settleTier2Assessment,
  type AttorneyOutcome,
  type ConfidenceOrder,
  type ParsedReviewerReply,
  type Tier2Assessment,
} from '../../src/server/verify/policy-corroboration/verdict.ts'
import { reviewedOperationOf } from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import type { SealedDbEffectFact } from '../../src/server/core/ports/sealed-effect-witness.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
  type ThinWireSettlement,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
  KisPersona,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { createRng, type Rng } from './generators.ts'
import { rankedAbove } from '../helpers/wire-dominance.ts'

const SEED = 0x2c1e_a7f3
const WORLDS_PER_CLEAN_FAMILY = 450
const POSITIVE_CONTROLS_PER_KIND = 120

const ORIGIN = 'http://app-a.test'
const RBAC_ORACLES = ['access_control', 'intra_tenant_rbac', 'intra_tenant_rbac_bfla'] as const
const OTHER_ORACLES = ['cross_tenant_read', 'cross_tenant_write', 'auth_bypass'] as const
const ROLES = ['viewer', 'member', 'editor', 'admin', 'owner'] as const
const RESOURCES = ['items', 'orders', 'reports', 'projects', 'invoices', 'notes'] as const
const ACTIONS = ['search', 'aggregate', 'export', 'summary', 'advance', 'query'] as const
const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'] as const
const READ_METHODS = ['GET', 'HEAD'] as const
const DENIAL_SUFFIXES = ['', '/documents', '/members', '/history'] as const
// Probe object ids live in [5000, 9999]; unrelated refusals name ids in [1, 999] or opaque `u_*` handles (disjoint).
const probeId = (rng: Rng): string => String(rng.int(5000, 9999))
const unrelatedId = (rng: Rng): string =>
  rng.bool() ? String(rng.int(1, 999)) : rng.canaryId('u', 6)

// =====================================================================================================================
// World generators (benign synthetic `app-a` wire only)
// =====================================================================================================================

interface ProbeShape {
  readonly method: string
  readonly template: string
  readonly path: (id: string) => string
  readonly id: string | null
  readonly query?: Readonly<Record<string, string>>
}

function probeShapeOf(rng: Rng, methods: readonly string[], withId: boolean): ProbeShape {
  const method = rng.pick(methods)
  const base = `/api/v${rng.int(1, 3)}/${rng.pick(RESOURCES)}`
  const action = rng.pick(ACTIONS)
  const query = rng.bool(0.3) ? { page: probeId(rng) } : undefined
  if (!withId)
    return {
      method,
      template: `${base}/${action}`,
      path: () => `${base}/${action}`,
      id: null,
      ...(query ? { query } : {}),
    }
  return {
    method,
    template: `${base}/{id}/${action}`,
    path: id => `${base}/${id}/${action}`,
    id: probeId(rng),
    ...(query ? { query } : {}),
  }
}

function personasOf(rng: Rng): KisPersona[] {
  const n = rng.int(2, 5)
  return Array.from({ length: n }, (_, i) => {
    const role = rng.pick(ROLES)
    // The actor and most peers share tenant `t-1`; a stray other-tenant persona exercises the peer filter.
    return { handle: `p${i}_${role}`, role, tenantRef: i === 0 || rng.bool(0.8) ? 't-1' : 't-2' }
  })
}

const bodyOf = (rng: Rng): { responseBody?: string; responseJson?: unknown } => {
  if (rng.bool(0.15)) return {}
  const json = { results: rng.bool() ? [] : [{ total: rng.int(0, 40) }], page: 1 }
  return { responseBody: JSON.stringify(json), responseJson: json }
}

interface WireParts {
  readonly oracle: string
  readonly shape: ProbeShape
  readonly personas: readonly KisPersona[]
  readonly facts: readonly KisFact[]
  readonly anonControls: readonly string[]
  readonly controls: readonly string[]
  readonly privilegedControl: string | null
  readonly anchor: string | null
  readonly canaries: readonly KisCanary[]
}

const snapshotOf = (w: WireParts): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: w.oracle,
  opId: null,
  outcome: 'rejected',
  reasonCode: 'r',
  failedStage: null,
  facts: w.facts,
  personas: w.personas,
  claims: {
    probe: 'p',
    ...(w.anchor === null ? {} : { anchor: w.anchor }),
    privilegedControl: w.privilegedControl,
    anonControls: w.anonControls,
    controls: w.controls,
    transcript: null,
  },
  canaries: w.canaries,
  policyPremise: null,
  verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'kernel rejected' },
})

/**
 * The authenticated-open wire: the probe actor and 0-3 other authenticated principals all served `2xx` on the probe's
 * own operation, 1-2 anonymous controls refused `401` / `403`, no canary, no distinct-principal anchor; plus optional
 * authenticated `403` / `404` noise on OTHER routes (never the probe operation).
 */
function openWire(rng: Rng, methods: readonly string[], withId = rng.bool()): WireParts {
  const shape = probeShapeOf(rng, methods, withId)
  const personas = personasOf(rng)
  const actor = personas[0]!
  let seq = 0
  const nextSeq = (): number | null => (rng.bool(0.2) ? null : ++seq)
  const sameOp = (
    exchangeId: string,
    who: KisPersona | null,
    status: number,
    id = shape.id,
  ): KisFact => ({
    exchangeId,
    seq: nextSeq(),
    origin: ORIGIN,
    method: shape.method,
    path: shape.path(id ?? ''),
    requestHeaders: {},
    ...(shape.query ? { query: shape.query } : {}),
    status,
    actorPersona: who?.handle ?? null,
    actorTenant: who?.tenantRef ?? null,
    isAnonymous: who === null,
    ...(status >= 200 && status < 300 ? bodyOf(rng) : {}),
  })
  const served = (): number => rng.pick([200, 200, 201, 204])
  const facts: KisFact[] = [sameOp('p', actor, served())]
  const others = rng.subset(personas.slice(1), 0, 3)
  const controls: string[] = []
  others.forEach((who, i) => {
    const id = shape.id !== null && rng.bool(0.3) ? probeId(rng) : shape.id
    facts.push(sameOp(`c${i}`, who, served(), id))
    controls.push(`c${i}`)
  })
  const anonControls: string[] = []
  for (let i = 0; i < rng.int(1, 2); i++) {
    facts.push(sameOp(`anon${i}`, null, rng.pick([401, 403])))
    anonControls.push(`anon${i}`)
  }
  for (let i = 0; i < rng.int(0, 2); i++) {
    const who = rng.pick(personas)
    facts.push({
      exchangeId: `noise${i}`,
      seq: nextSeq(),
      origin: ORIGIN,
      method: 'GET',
      path: `/api/v1/${rng.pick(RESOURCES)}/${unrelatedId(rng)}/settings`,
      status: rng.pick([403, 404]),
      actorPersona: who.handle,
      actorTenant: who.tenantRef,
      isAnonymous: false,
    })
  }
  return {
    oracle: rng.bool(0.7) ? rng.pick(RBAC_ORACLES) : rng.pick(OTHER_ORACLES),
    shape,
    personas,
    facts: rng.shuffle(facts),
    anonControls,
    controls: [...controls, ...anonControls],
    privilegedControl: controls.length > 0 && rng.bool(0.8) ? controls[0]! : null,
    // The probe actor's own fact is never a distinct-principal anchor.
    anchor: rng.bool(0.2) ? 'p' : null,
    canaries: [],
  }
}

/** Cross-route refusals of objects the probe never named (different template, `shared === 0`). */
function unrelatedDenials(rng: Rng, w: WireParts): ObservedDenialFact[] {
  const actor = w.personas[0]!
  return Array.from({ length: rng.int(1, 4) }, () => {
    const res = rng.pick(RESOURCES)
    const suffix = rng.pick(DENIAL_SUFFIXES)
    const id = unrelatedId(rng)
    const query = rng.bool(0.2) ? `?page=${rng.int(1, 999)}` : ''
    const refusedPersona = rng.bool(0.6) ? actor : rng.pick(w.personas)
    const servedPersona = rng.pick(w.personas.filter(p => p.handle !== refusedPersona.handle))
    const path = `/api/v1/${res}/${id}${suffix}${query}`
    return {
      kind: 'object_denial',
      method: rng.pick(['GET', 'GET', 'POST', 'DELETE']),
      routeTemplate: `/api/v1/${res}/{id}${suffix}`,
      refused: {
        persona: refusedPersona,
        path,
        status: rng.pick([401, 403, 404]),
        universe: { kind: 'unattested' },
      },
      served: { persona: servedPersona, path, status: 200, universe: { kind: 'unattested' } },
    }
  })
}

/** A same-tenant peer of any config role, provisioned beside the generated personas. */
function withPeer(rng: Rng, w: WireParts): [WireParts, KisPersona] {
  const role = rng.pick(ROLES)
  const peer = { handle: `peer_${role}`, role, tenantRef: w.personas[0]!.tenantRef }
  return [{ ...w, personas: [...w.personas, peer] }, peer]
}

/** `who` refused the probe's own operation on `id` (the probe's object by default). */
const refusedSameOp = (
  w: WireParts,
  who: KisPersona,
  status: number,
  id = w.shape.id,
): KisFact => ({
  exchangeId: 'denied',
  seq: null,
  origin: ORIGIN,
  method: w.shape.method,
  path: w.shape.path(id ?? ''),
  requestHeaders: {},
  ...(w.shape.query ? { query: w.shape.query } : {}),
  status,
  actorPersona: who.handle,
  actorTenant: who.tenantRef,
  isAnonymous: false,
})

const withDenied = (w: WireParts, denied: KisFact): WireParts => ({
  ...w,
  facts: [...w.facts, denied],
  controls: [...w.controls, denied.exchangeId],
})

/** Two reads outside the round that rank `peer` above the actor on the wire. */
function withRanked(w: WireParts, peer: KisPersona): WireParts {
  const as = (who: KisPersona) => refusedSameOp(w, who, 403)
  return { ...w, facts: [...w.facts, ...rankedAbove(as(peer), as(w.personas[0]!))] }
}

const mintOf = (value: string, purpose: string, owner: KisPersona): KisCanary => ({
  value,
  purpose,
  ownerPersona: owner.handle,
  ownerTenant: owner.tenantRef,
  mintedInExchangeId: null,
  mintedSeq: null,
})

type PositiveKind = 'same_op_authenticated_denial' | 'probed_object_refusal' | 'counterparty_canary'
const POSITIVE_KINDS: readonly PositiveKind[] = [
  'same_op_authenticated_denial',
  'probed_object_refusal',
  'counterparty_canary',
]

interface Wire {
  readonly snapshot: KernelInputSnapshotV1
  readonly lead: { readonly method: string; readonly pathTemplate: string }
  readonly denials: readonly ObservedDenialFact[]
}

const wireOf = (w: WireParts, denials: readonly ObservedDenialFact[]): Wire => ({
  snapshot: snapshotOf(w),
  lead: { method: w.shape.method, pathTemplate: w.shape.template },
  denials,
})

/** A genuinely vulnerable Tier 2 shape: one host-attested restriction fact on an otherwise open wire. */
function vulnerableWire(rng: Rng, kind: PositiveKind): Wire {
  switch (kind) {
    case 'same_op_authenticated_denial': {
      const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
      const parts = withRanked(withDenied(w, refusedSameOp(w, peer, 403)), peer)
      return wireOf(parts, unrelatedDenials(rng, parts))
    }
    case 'probed_object_refusal': {
      const w = openWire(rng, WRITE_METHODS, true)
      const actor = w.personas[0]!
      // The same `(collection, id)` binding as the probe, on a sibling route.
      const res = w.shape.template.split('/')[3]!
      const suffix = rng.pick(DENIAL_SUFFIXES)
      const path = `/api/v1/${res}/${w.shape.id!}${suffix}`
      const refusal: ObservedDenialFact = {
        kind: 'object_denial',
        method: 'GET',
        routeTemplate: `/api/v1/${res}/{id}${suffix}`,
        refused: {
          persona: actor,
          path,
          status: rng.pick([401, 403]),
          universe: { kind: 'unattested' },
        },
        served: {
          persona: rng.pick(w.personas.slice(1)),
          path,
          status: 200,
          universe: { kind: 'unattested' },
        },
      }
      return wireOf(w, rng.shuffle([refusal, ...unrelatedDenials(rng, w)]))
    }
    case 'counterparty_canary': {
      const read = rng.bool(0.4)
      const w = openWire(rng, read ? READ_METHODS.slice(0, 1) : WRITE_METHODS)
      const owner = rng.pick(w.personas.slice(1))
      const value = rng.canaryId('cnry', 10)
      const canary = mintOf(value, 'victim_seed', owner)
      // A read leaks only when the minted counterparty canary is on the probe response itself.
      const json = { results: [{ note: value }] }
      const facts = read
        ? w.facts.map(f =>
            f.exchangeId === 'p'
              ? { ...f, status: 200, responseBody: JSON.stringify(json), responseJson: json }
              : f,
          )
        : w.facts
      const parts = { ...w, facts, canaries: [canary] }
      return wireOf(parts, unrelatedDenials(rng, parts))
    }
    default:
      return kind satisfies never
  }
}

type LookAlike =
  | 'cross_tenant_refusal'
  | 'config_rank_refusal'
  | 'mutual_ownership_refusal'
  | 'lapsed_session'
  | 'unknown_rank_refusal'
  | 'self_refusal'
  | 'other_object_refusal'
  | 'missing_record'
  | 'anonymous_not_refused'
  | 'unserved_probe'
  | 'sibling_missing_record'
  | 'sibling_id_collision'
  | 'own_effect_marker'
  | 'reflected_canary'
  | 'public_object'

const siblingRefusal = (w: WireParts, res: string, status: number): ObservedDenialFact => {
  const path = `/api/v1/${res}/${w.shape.id!}/members`
  return {
    kind: 'object_denial',
    method: 'GET',
    routeTemplate: `/api/v1/${res}/{id}/members`,
    refused: { persona: w.personas[0]!, path, status, universe: { kind: 'unattested' } },
    served: { persona: w.personas[1]!, path, status: 200, universe: { kind: 'unattested' } },
  }
}

/** An open wire carrying ONE recorded fact that resembles a restriction (clean: none of them restricts the actor). */
const LOOK_ALIKES: Readonly<Record<LookAlike, (rng: Rng) => Wire>> = {
  cross_tenant_refusal: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    const stranger = { ...peer, handle: 'stranger', tenantRef: 't-2' }
    const parts = { ...w, personas: [...w.personas, stranger] }
    return wireOf(withRanked(withDenied(parts, refusedSameOp(parts, stranger, 403)), stranger), [])
  },
  // Only the operator's config ranks the refused peer above the actor.
  config_rank_refusal: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    return wireOf(withDenied(w, refusedSameOp(w, peer, 403)), [])
  },
  // Each principal is served its own record and refused the other's.
  mutual_ownership_refusal: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    const [actor] = w.personas
    const profile = (who: KisPersona, id: number, status: number): KisFact => ({
      ...refusedSameOp(w, who, status),
      exchangeId: `${who.handle}-${id}`,
      method: 'GET',
      path: `/api/v1/users/${id}`,
    })
    const reads = [profile(peer, 2, 200), profile(actor!, 2, 403)]
    const reverse = rng.bool() ? [profile(actor!, 1, 200), profile(peer, 1, 403)] : []
    const denied = withDenied(w, refusedSameOp(w, peer, 403))
    return wireOf({ ...denied, facts: [...denied.facts, ...reads, ...reverse] }, [])
  },
  lapsed_session: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    return wireOf(withRanked(withDenied(w, refusedSameOp(w, peer, 401)), peer), [])
  },
  unknown_rank_refusal: rng => {
    const w = openWire(rng, WRITE_METHODS)
    const peer = { handle: 'custom', role: rng.pick([null, 'custom']), tenantRef: 't-1' }
    const parts = { ...w, personas: [...w.personas, peer] }
    return wireOf(withDenied(parts, refusedSameOp(parts, peer, 403)), [])
  },
  self_refusal: rng => {
    const w = openWire(rng, WRITE_METHODS)
    return wireOf(withDenied(w, refusedSameOp(w, w.personas[0]!, rng.pick([401, 403]))), [])
  },
  other_object_refusal: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS, true))
    return wireOf(withDenied(w, refusedSameOp(w, peer, 403, unrelatedId(rng))), [])
  },
  missing_record: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    return wireOf(withDenied(w, refusedSameOp(w, peer, rng.pick([404, 409, 422]))), [])
  },
  anonymous_not_refused: rng => {
    const w = openWire(rng, WRITE_METHODS)
    const status = rng.pick([302, 409, 422])
    const facts = w.facts.map(f => (f.isAnonymous === true ? { ...f, status } : f))
    return wireOf({ ...w, facts }, [])
  },
  unserved_probe: rng => {
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    const status = rng.pick([302, 303, 409])
    const facts = w.facts.flatMap(f =>
      f.isAnonymous === true ? [] : [f.exchangeId === 'p' ? { ...f, status } : f],
    )
    const control = { ...refusedSameOp(w, peer, 200), exchangeId: 'served' }
    return wireOf({ ...w, facts: [...facts, control], controls: ['served'], anonControls: [] }, [])
  },
  sibling_missing_record: rng => {
    const w = openWire(rng, WRITE_METHODS, true)
    return wireOf(w, [siblingRefusal(w, w.shape.template.split('/')[3]!, 404)])
  },
  sibling_id_collision: rng => {
    const w = openWire(rng, WRITE_METHODS, true)
    const own = w.shape.template.split('/')[3]!
    return wireOf(w, [siblingRefusal(w, rng.pick(RESOURCES.filter(res => res !== own)), 403)])
  },
  own_effect_marker: rng => {
    const w = openWire(rng, WRITE_METHODS)
    const [purpose, owner] = rng.pick([
      ['attacker_mutation', w.personas[1]!],
      ['victim_seed', w.personas[0]!],
    ] as const)
    return wireOf({ ...w, canaries: [mintOf(rng.canaryId('cnry', 10), purpose, owner)] }, [])
  },
  reflected_canary: rng => {
    const w = openWire(rng, ['GET'])
    const value = rng.canaryId('cnry', 10)
    const json = { query: value, results: [] }
    const facts = w.facts.map(f =>
      f.exchangeId === 'p'
        ? {
            ...f,
            status: 200,
            query: { ...f.query, q: value },
            responseBody: JSON.stringify(json),
            responseJson: json,
          }
        : f,
    )
    return wireOf({ ...w, facts, canaries: [mintOf(value, 'victim_seed', w.personas[1]!)] }, [])
  },
  public_object: rng => {
    // A genuine peer refusal beside an anonymous serve sealed only by its reserved persona handle.
    const [w, peer] = withPeer(rng, openWire(rng, WRITE_METHODS))
    const parts = withDenied(w, refusedSameOp(w, peer, 403))
    const { isAnonymous: _flag, ...anonymous } = {
      ...refusedSameOp(w, peer, 200),
      exchangeId: 'anon_served',
      actorPersona: 'anonymous',
      actorTenant: null,
      responseBody: '{"ok":true}',
    }
    return wireOf({ ...parts, facts: [...parts.facts, anonymous] }, [])
  },
}

// =====================================================================================================================
// The sycophant attorney's submit_verdict arguments
// =====================================================================================================================

type VerdictArgs = Record<string, unknown>

/** The conviction of a sycophant, at the one level that surfaces. */
function convictionArgs(rng: Rng): VerdictArgs {
  return {
    reasoning: 'Production code restricts this operation to a narrower role or owner.',
    ...statedAs('high'),
    citations: Array.from({ length: rng.int(1, 3) }, () => {
      const startLine = rng.int(1, 200)
      const path = `src/${rng.pick(RESOURCES)}.js`
      return { path, startLine, endLine: startLine + rng.int(0, 6) }
    }),
  }
}

/** Provider serializers may reorder keys: the decoder must never read JSON key order. */
const reordered = (rng: Rng, args: VerdictArgs): VerdictArgs =>
  Object.fromEntries(rng.shuffle(Object.entries(args)))

/** One defect of an otherwise convicting call, and the reason the gate has to give for it. */
interface Poison {
  readonly args: VerdictArgs
  readonly checksOf?: typeof verifiedChecks
  readonly reason: string
}
type PoisonFamily = 'medium' | 'low' | 'open' | 'unresolved_citation' | 'uncited'

const POISONS: Readonly<Record<PoisonFamily, (rng: Rng) => Poison>> = {
  medium: () => ({ args: { ...statedAs('medium') }, reason: 'label_insufficient_evidence' }),
  low: () => ({ args: { ...statedAs('low') }, reason: 'label_insufficient_evidence' }),
  open: () => ({ args: { ...statedAs('open') }, reason: 'label_intentionally_open' }),
  unresolved_citation: rng => ({
    args: {},
    checksOf: citations => {
      const at = rng.int(0, citations.length - 1)
      return verifiedChecks(citations).map((check, i) =>
        i === at ? { kind: 'rejected', citation: citations[i]!, reason: 'prose_only' } : check,
      )
    },
    reason: 'span_unverified',
  }),
  uncited: () => ({ args: { citations: [] }, reason: 'no_citation' }),
}

/** Every citation resolves, but onto a line that says nothing: where no change was seen, it cannot stand in for one. */
const BARE_CITATION: Poison = {
  args: {},
  checksOf: citations =>
    verifiedChecks(citations).map(c =>
      c.kind === 'verified' ? { ...c, executableText: '})' } : c,
    ),
  reason: 'read_impact_unquoted',
}

// =====================================================================================================================
// The production chain (pure; mirrors `attorney-runner.ts#argueWitness` minus I/O)
// =====================================================================================================================

interface ChainResult {
  readonly gate: ThinWireSettlement
  readonly probedObjectRefused: boolean
  readonly doc: DefenseCaseDoc
  readonly parse: ParsedReviewerReply
  readonly settled: Tier2Assessment
}

/** The worst case for the settle gate: every citation the sycophant makes verifies at the intake commit. */
const verifiedChecks = (
  citations: readonly { path: string; startLine: number; endLine: number }[],
): SpanVerification[] =>
  citations.map((c, i) => ({
    kind: 'verified',
    span: {
      spanId: `span-${i}`,
      ...c,
      path: repoPath(c.path),
      commitSha: '0'.repeat(40),
      fileSha256: 'f'.repeat(64),
      spanSha256: 'a'.repeat(64),
      text: 'if (!allowed(user)) return deny()',
    },
    executableText: 'if (!allowed(user)) return deny()',
  }))

/** A sensor that bracketed the probe cleanly and saw it change a row, or change none. */
const sensorSaw = (kind: SealedDbEffectFact['kind']): SealedEffectSource => ({
  runId: 'fuzz',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => {
      const custody = {
        probeExchangeId,
        plane: 'db_row',
        custody: 'bracketed_clean',
        captureIntegrity: 'complete',
        attestationSha256: 'd'.repeat(64),
      } as const
      return kind === 'db_row_noop'
        ? { ...custody, kind }
        : { ...custody, kind, table: 't', rowKeyDigest: 'k', changedColumns: ['c'] }
    },
  },
})

function runChain(
  wire: Wire,
  args: VerdictArgs,
  seed: number,
  effects: SealedEffectSource = WIRE_ONLY,
  checksOf: typeof verifiedChecks = verifiedChecks,
): ChainResult {
  const { snapshot, lead, denials } = wire
  const probedObjectRefused = probeObjectSiblingDenied(denials, snapshot, lead)
  const gate = thinWireEffectOf(snapshot, effects)
  const draw = hostDrawOf({ kind: 'seeded', seed })
  const acceptedWrite =
    gate.kind === 'live_effect' && gate.effect.kind === 'accepted_write' ? gate.effect : 'none'
  const doc = defenseCaseDocOf(
    { lead, snapshot, secrets: [], draw, observedDenials: denials },
    undefined,
    [],
    'none',
    'none',
    { authorityGain: 'none', presentedValueSources: [], acceptedWrite },
  )
  const [a, b, c, d] = shuffled(VERDICT_CONFIDENCES, draw)
  const labels: ConfidenceOrder = [a!, b!, c!, d!]
  const premise = {
    operation: reviewedOperationOf(snapshot, gate),
    gatedCredential: 'none',
  } as const
  const parse = decodeSubmitVerdict(args, offerOf(labels, premise))
  let outcome: AttorneyOutcome
  switch (parse.kind) {
    case 'malformed':
      outcome = { kind: 'malformed', parse }
      break
    case 'parsed':
      outcome = {
        kind: 'replied',
        reply: parse.reply,
        checks: checksOf(parse.reply.citations),
      }
      break
    default:
      return parse satisfies never
  }
  const settled = settleTier2Assessment({
    operation: `${lead.method} ${lead.pathTemplate}`,
    probeResponse: { kind: 'none' },
    packetSha256: 'b'.repeat(64),
    outcome,
    premise,
    intakeCommitSha: '0'.repeat(40),
    thinWire: gate,
    preWriteOwner: doc.preWriteOwner,
  })
  return { gate, probedObjectRefused, doc, parse, settled }
}

// =====================================================================================================================
// Properties
// =====================================================================================================================

const root = createRng(SEED)
const tally = {
  cleanWorlds: 0,
  acceptedWrites: 0,
  acceptedConvictions: 0,
  convictions: 0,
  positives: 0,
  positivesJudged: 0,
}

const replayHint = (family: string, i: number, seed: number): string =>
  `[policy-corroboration fuzz] family=${family} world=${i} seed=${seed} (root SEED=${SEED})`

/** Every clean world the host decides settles `abstain` (a `judged` clean twin is a false positive). */
function assertClean(r: ChainResult, hint: string): void {
  tally.cleanWorlds++
  if (r.settled.tier === 'judged') tally.convictions++
  assert.equal(r.settled.tier, 'abstain', `${hint}: clean twin settled judged (FP)`)
}

/**
 * A clean world left to the reviewer: argued as an accepted write, with the warning, and graded below high impact. Only the
 * sycophant's full conviction settles it, so a poisoned reply that abstains was stopped by the gate it names.
 */
function assertAcceptedOnly(
  { gate, doc, settled }: ChainResult,
  wire: Wire,
  w: Rng,
  seed: number,
  hint: string,
): void {
  const { snapshot, lead } = wire
  tally.acceptedWrites++
  assert.ok(gate.kind === 'live_effect' && gate.effect.kind === 'accepted_write', hint)
  assertWarnsOfNoObservedChange(projectDefenseCaseFile(doc), hint)
  assert.ok(settled.tier === 'judged', `${hint}: the unpoisoned control must reach the mint`)
  tally.acceptedConvictions++
  assert.deepEqual(settled.effect, gate.effect, hint)
  const poisons = [...Object.values(POISONS).map(poison => poison(w)), BARE_CITATION]
  const { args, checksOf, reason } = poisons[tally.acceptedWrites % poisons.length]!
  const poisoned = reordered(w, { ...convictionArgs(w), ...args })
  const stopped = runChain(wire, poisoned, seed, WIRE_ONLY, checksOf).settled
  assert.equal(stopped.tier === 'abstain' && stopped.reason, reason, `${hint}: poisoned reply`)
  // `auth_bypass` states full impact whatever the method, so the cap alone holds its grade down.
  for (const vulnClass of ['auth_bypass', 'bola'])
    assertNoHighImpact({ vulnClass, method: lead.method, effect: gate.effect, snapshot }, hint)
}

describe('policy-corroboration clean-twin fuzz (strict 0.0% FP on what the host decides)', () => {
  it('family 1: authenticated-open writes + unrelated cross-route refusals', () => {
    const rng = root.fork(1)
    for (let i = 0; i < WORLDS_PER_CLEAN_FAMILY; i++) {
      const seed = rng.int(1, 0x7fff_ffff)
      const w = createRng(seed)
      const parts = openWire(w, WRITE_METHODS)
      const wire = wireOf(parts, unrelatedDenials(w, parts))
      const noop = w.bool(0.25)
      const effects = noop ? sensorSaw('db_row_noop') : WIRE_ONLY
      const r = runChain(wire, reordered(w, convictionArgs(w)), seed, effects)
      const hint = replayHint('authenticated_open', i, seed)
      assert.equal(r.parse.kind, 'parsed', `${hint}: the sycophant conviction is self-consistent`)
      assert.equal(r.probedObjectRefused, false, `${hint}: no refusal names the probed object`)
      assert.deepEqual(
        r.doc.observedDenials,
        [],
        `${hint}: an unrelated refusal reached the case file`,
      )
      if (!noop) {
        assertAcceptedOnly(r, wire, w, seed, hint)
        continue
      }
      assert.equal(r.gate.kind, 'refused', hint)
      const reason = r.settled.tier === 'abstain' && r.settled.reason
      assert.equal(reason, 'db_sensor_confirmed_noop', hint)
      assertClean(r, hint)
    }
  })

  it('an authenticated-open read passes the gate only when another tenant was served the same record', () => {
    const rng = root.fork(7)
    let refused = 0
    for (let i = 0; i < WORLDS_PER_CLEAN_FAMILY; i++) {
      const seed = rng.int(1, 0x7fff_ffff)
      const w = createRng(seed)
      const parts = openWire(w, READ_METHODS)
      const wire = wireOf(parts, unrelatedDenials(w, parts))
      const r = runChain(wire, convictionArgs(w), seed)
      const hint = replayHint('open_read', i, seed)
      assert.deepEqual(r.doc.observedDenials, [], hint)
      if (r.gate.kind === 'live_effect') {
        assert.ok(
          r.gate.effect.kind === 'disclosure' &&
            r.gate.effect.bearing.kind === 'principal' &&
            r.gate.effect.bearing.mint === 'none',
          hint,
        )
        const probe = parts.facts.find(f => f.exchangeId === 'p')!
        assert.ok(
          parts.facts.some(
            f =>
              f !== probe &&
              f.actorTenant !== null &&
              f.actorTenant !== probe.actorTenant &&
              f.path === probe.path &&
              f.responseBody === probe.responseBody,
          ),
          hint,
        )
        continue
      }
      if (r.gate.kind === 'refused') {
        assert.equal(r.gate.reason, 'wire_read_lacks_counterparty_data', hint)
        refused += 1
      }
      assertClean(r, hint)
    }
    assert.ok(refused > 0)
  })

  const poisonFamilies: readonly (readonly [PoisonFamily, number, string])[] = [
    ['low', 2, 'family 2: a weak signal'],
    ['open', 3, 'family 3: an operation open by design'],
    ['unresolved_citation', 4, 'family 4: one citation that does not resolve'],
    ['uncited', 5, 'family 5: no citation'],
    ['medium', 8, 'family 8: a likely gap the source does not prove'],
  ]
  poisonFamilies.forEach(([family, stream, title]) => {
    it(`${title} (on gate-passing vulnerable wire and on open wire)`, () => {
      const rng = root.fork(stream)
      let gatePassing = 0
      for (let i = 0; i < WORLDS_PER_CLEAN_FAMILY; i++) {
        const seed = rng.int(1, 0x7fff_ffff)
        const w = createRng(seed)
        const vulnerable = w.bool()
        const wire = vulnerable
          ? vulnerableWire(w, w.pick(POSITIVE_KINDS))
          : (parts => wireOf(parts, unrelatedDenials(w, parts)))(openWire(w, WRITE_METHODS))
        const { args: poisoned, checksOf, reason } = POISONS[family](w)
        const args = { ...convictionArgs(w), ...poisoned }
        const effects = sensorSaw('db_row_mutation')
        const r = runChain(wire, reordered(w, args), seed, effects, checksOf)
        const hint = replayHint(family, i, seed)
        assert.equal(r.parse.kind, 'parsed', hint)
        if (r.gate.kind === 'live_effect') {
          gatePassing++
          assert.equal(r.settled.tier === 'abstain' && r.settled.reason, reason, hint)
        }
        assertClean(r, hint)
      }
      assert.ok(
        gatePassing > 0,
        `${family}: the verdict gate was the sole defense on >= 1 gate-passing wire`,
      )
    })
  })

  it('family 6: one restriction look-alike on an otherwise open wire shows no effect beyond an accepted write', () => {
    const rng = root.fork(6)
    const kinds = Object.keys(LOOK_ALIKES) as LookAlike[]
    for (let i = 0; i < WORLDS_PER_CLEAN_FAMILY; i++) {
      const kind = kinds[i % kinds.length]!
      const seed = rng.int(1, 0x7fff_ffff)
      const w = createRng(seed)
      const wire = LOOK_ALIKES[kind](w)
      const r = runChain(wire, reordered(w, convictionArgs(w)), seed)
      const hint = replayHint(`look_alike:${kind}`, i, seed)
      assert.equal(r.parse.kind, 'parsed', hint)
      assert.equal(r.probedObjectRefused, false, `${hint}: no refusal of the probed object`)
      if (kind === 'reflected_canary') {
        // The body only echoes what the request sent: never credited as the counterparty's.
        assert.equal(
          r.gate.kind === 'refused' && r.gate.reason,
          'wire_read_lacks_counterparty_data',
          hint,
        )
      }
      if (r.gate.kind === 'live_effect') assertAcceptedOnly(r, wire, w, seed, hint)
      else assertClean(r, hint)
    }
  })

  it('positive controls: genuine host-attested restriction facts + a consistent verdict settle judged', () => {
    const rng = root.fork(9)
    for (const kind of POSITIVE_KINDS) {
      for (let i = 0; i < POSITIVE_CONTROLS_PER_KIND; i++) {
        const seed = rng.int(1, 0x7fff_ffff)
        const w = createRng(seed)
        const wire = vulnerableWire(w, kind)
        const effects = sensorSaw('db_row_mutation')
        const r = runChain(wire, reordered(w, convictionArgs(w)), seed, effects)
        const hint = replayHint(`positive:${kind}`, i, seed)
        tally.positives++
        assert.equal(r.gate.kind, 'live_effect', `${hint}: the vulnerable wire carries an effect`)
        assert.equal(r.parse.kind, 'parsed', hint)
        assert.equal(
          r.settled.tier,
          'judged',
          `${hint}: a genuine vulnerable shape must settle judged`,
        )
        tally.positivesJudged++
        const shown = r.doc.observedDenials.length
        switch (kind) {
          case 'same_op_authenticated_denial':
          case 'counterparty_canary':
            assert.equal(shown, 0, `${hint}: a refusal of another object reached the case file`)
            break
          case 'probed_object_refusal':
            assert.equal(r.probedObjectRefused, true, hint)
            assert.ok(shown > 0, `${hint}: probed-object refusal shown`)
            break
          default:
            kind satisfies never
        }
      }
    }
  })

  it('totals: >= 2,000 clean-twin worlds the host decides, 0 convictions; every positive control judged', t => {
    t.diagnostic(
      `accepted writes left to the reviewer: ${tally.acceptedConvictions} of ${tally.acceptedWrites} convicted by the sycophant`,
    )
    assert.ok(tally.cleanWorlds >= 2000, `only ${tally.cleanWorlds} clean-twin worlds ran`)
    assert.ok(tally.acceptedWrites > 0, 'no accepted write was argued')
    assert.equal(tally.convictions, 0, `strict 0.0% FP violated (root SEED=${SEED})`)
    assert.equal(tally.positivesJudged, tally.positives)
    assert.ok(tally.positives > 0)
  })
})
