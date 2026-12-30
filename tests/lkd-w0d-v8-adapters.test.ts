/**
 * @kernel
 * LKD W0d: the collapsed V8 causal adapters on ONE real sealed projection. Each adapter pins a confirming TP beside
 * rejecting clean twins (falsifier X5: an undeclared persona privilege never confirms, whatever its handle or role word
 * says), plus the temporal-revocation adapter and the live conservation oracle, whose verdicts this stream leaves as they are.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  adaptCryptoScopeReplay,
  type CryptoScopeReplayEvidence,
  type PersonaBounded,
} from '../src/server/kernel/causal/adapters/crypto-scope-replay-adapter.ts'
import type { CausalAdapterEvaluation } from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import {
  adaptParserCacheDiff,
  type ParserCacheDiffEvidence,
} from '../src/server/kernel/causal/adapters/parser-cache-diff-adapter.ts'
import {
  adaptTemporalRevocation,
  type TemporalRevocationEvidence,
} from '../src/server/kernel/causal/adapters/temporal-revocation-adapter.ts'
import type { ReadDisclosureEffect } from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  personaTenancyContrast,
  type PersonaPrivilege,
} from '../src/server/kernel/ir/persona-privilege.ts'
import { evaluateUniversalImpact } from '../src/server/kernel/oracles/universal-impact.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { brandWitnessed, type UniversalImpactPin } from './helpers/parity-universal-impact-pin.ts'

const ORIGIN = 'https://app-a.example.test'
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const SIGNED = 'c2lnbmVkLWZvci1vd24tZG9j'
const ALTERED = 'c2lnbmVkLWZvci1vd24tZG9k'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
interface Req {
  readonly who: string | null
  readonly target: string
  readonly status: number
  readonly body: unknown
  readonly method?: string
  readonly send?: unknown
  readonly headers?: Record<string, string>
}
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
/** One exchange whose `sid` cookie is the vault credential of the persona handle it names (broker wire custody). */
function hop(r: Req): Raw {
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms:
      r.who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(r.who) }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      r.who === null
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: r.who, atomHmacs: [hmac(r.who)] },
  }
  return {
    origin: ORIGIN,
    method: r.method ?? 'GET',
    pathAndQuery: r.target,
    requestHeaders: {
      accept: 'application/json',
      ...(r.who === null ? {} : { cookie: `sid=${r.who}` }),
      ...(r.send === undefined ? {} : { 'content-type': 'application/json' }),
      ...r.headers,
    },
    ...(r.send === undefined ? {} : { requestBody: JSON.stringify(r.send) }),
    status: r.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(r.body),
    wireAuthCustody: { kind: 'projected', custody },
  }
}
function project(exchanges: readonly RawFactExchangeInput[]) {
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  return { p, arms: facts.map(f => p.arm(f)!) }
}
/** Seals the named hops in host order. */
function seal<K extends string>(
  hops: readonly (readonly [K, Req])[],
): { readonly p: FactEvidenceProjection; readonly arm: Readonly<Record<K, CustodyArm>> } {
  const { p, arms } = project(
    hops.map(([, r], i) => ({ ...hop(r), exchangeId: `ex-${i + 1}`, seq: i + 1 })),
  )
  const arm = Object.fromEntries(hops.map(([k], i) => [k, arms[i]!]))
  return { p, arm: arm as Record<K, CustodyArm> }
}

const reasonOf = (r: CausalAdapterEvaluation): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return 'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
}
const confirms = (r: CausalAdapterEvaluation): void =>
  assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
const rejects = (r: CausalAdapterEvaluation, reason: string): void => {
  assert.equal(r.confirmed, false)
  assert.equal(reasonOf(r), reason, JSON.stringify(r))
}

const member = (...tenants: string[]): PersonaPrivilege => ({
  kind: 'declared',
  grants: tenants.map(tenant => ({ kind: 'tenant', tenant })),
})
const PLATFORM: PersonaPrivilege = { kind: 'declared', grants: [{ kind: 'platform' }] }
const OPAQUE: PersonaPrivilege = { kind: 'opaque' }
/** The actor's handle is `support` (a word the V8 hydrators read as a low-privilege role). */
const ACTOR = 'support'
type Parties = Pick<PersonaBounded, 'actor' | 'victim'>
const parties = (actor: PersonaPrivilege = member('t-a')): Parties => ({
  actor: { personaHandle: ACTOR, privilege: actor },
  victim: { personaHandle: 'owner', privilege: member('t-b') },
})
const denied = { status: 403, body: { error: 'denied' } }
const secretMint = (
  plant: CustodyArm,
  lowBefore: CustodyArm,
  exposure: CustodyArm,
  anonControl: CustodyArm,
): Extract<ReadDisclosureEffect, { readonly kind: 'secret_mint' }> => ({
  kind: 'secret_mint',
  mint: { mintId: 's-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET },
  plant,
  viewerBaseline: { kind: 'observed', arm: lowBefore },
  exposure,
  fieldPath: [{ kind: 'key', key: 'memo' }],
  anonControl,
  otherWrites: [],
})
const plant: Req = {
  who: 'owner',
  method: 'PATCH',
  target: '/api/files/d-vic7',
  send: { memo: SECRET },
  status: 200,
  body: { ok: true },
}

/** The privileges no adapter may confirm under, with the code each rejects with. */
const NEVER: readonly (readonly [string, PersonaPrivilege, string])[] = [
  ['undeclared', OPAQUE, 'persona_privilege_opaque'],
  ['declared with no grant', member(), 'persona_privilege_opaque'],
  ['declared under a blank tenant', member(' '), 'persona_privilege_opaque'],
  ['a member of the victim tenant', member('t-a', 'T-B '), 'actor_shares_victim_tenant'],
  ['platform scope', PLATFORM, 'actor_shares_victim_tenant'],
]

describe('PersonaPrivilege: declared grants only', () => {
  it('TP: two declared tenants are disjoint, and the anonymous persona holds no grant', () => {
    assert.equal(personaTenancyContrast(member('t-a'), member('t-b')), 'disjoint')
    assert.equal(personaTenancyContrast({ kind: 'anon' }, member('t-b')), 'disjoint')
  })
  it('FP X5: undeclared, grantless and shared privileges never read disjoint', () => {
    for (const [name, privilege] of NEVER)
      assert.notEqual(personaTenancyContrast(privilege, member('t-b')), 'disjoint', name)
    for (const victim of [OPAQUE, PLATFORM, member(), { kind: 'anon' } as const])
      assert.equal(personaTenancyContrast(member('t-a'), victim), 'unknown')
  })
  it('FP X5: a decoded privilege of an unknown shape is undeclared', () => {
    const forged = { kind: 'superuser' } as unknown as PersonaPrivilege
    assert.equal(personaTenancyContrast(forged, member('t-b')), 'unknown')
  })
})

describe('adaptCryptoScopeReplay', () => {
  interface Case {
    readonly p?: Parties
    /** How a request presents the signed value (default: a query parameter). */
    readonly carry?: (doc: string, sig: string) => Pick<Req, 'target' | 'headers'>
    readonly issuance?: Partial<Req>
    readonly tampered?: Partial<Req>
    readonly sourceDoc?: string
    readonly replay?: Partial<Req>
    readonly handle?: string
  }
  const query = (doc: string, sig: string) => ({ target: `/api/files/${doc}/raw?sig=${sig}` })
  function run(c: Case = {}): CausalAdapterEvaluation {
    const who = c.handle ?? ACTOR
    const carry = c.carry ?? query
    const read = (sig: string, doc = 'd-vic7'): Req => ({
      who,
      ...carry(doc, sig),
      status: 200,
      body: { id: doc, title: 't' },
    })
    const { p, arm } = seal([
      [
        'issuance',
        {
          who,
          method: 'POST',
          target: '/api/links',
          send: { doc: 'd-own1' },
          status: 200,
          body: { signed: SIGNED },
          ...c.issuance,
        },
      ],
      ['source', read(SIGNED, c.sourceDoc ?? 'd-own1')],
      ['low', read(SIGNED)],
      ['plant', plant],
      ['tampered', { ...read(ALTERED), ...denied, ...c.tampered }],
      ['peer', { ...read(SIGNED), who: 'peer', ...denied }],
      ['replay', { ...read(SIGNED), body: { id: 'd-vic7', memo: SECRET }, ...c.replay }],
      ['anon', { ...read(SIGNED), who: null, status: 401, body: { error: 'login' } }],
    ])
    const who2 = c.p ?? parties()
    const e: CryptoScopeReplayEvidence = {
      family: 'cryptographic_scope_replay',
      ...who2,
      control: { kind: 'peer_denied', ctrl: arm.peer, tenancy: 'cross_tenant' },
      premises: [],
      issuance: arm.issuance,
      sourceUse: arm.source,
      tampered: arm.tampered,
      replay: arm.replay,
      effect: {
        kind: 'read_disclosure',
        disclosure: secretMint(arm.plant, arm.low, arm.replay, arm.anon),
      },
    }
    return adaptCryptoScopeReplay(e, p)
  }

  it("TP: the actor's own signed value is accepted on another tenant's resource", () => {
    confirms(run())
  })
  it('TP: the value is found on any carrier, here an unlisted header, issued inside a served URL', () => {
    const carry = (doc: string, sig: string) => ({
      target: `/api/files/${doc}/raw`,
      headers: { 'x-acme-sig': sig },
    })
    const issuance = { body: { url: `${ORIGIN}/api/files/d-own1/raw?s=${SIGNED}` } }
    confirms(run({ carry, issuance }))
  })
  it('TP: an isolated altered value refused as invalid (422) is a verified value', () => {
    confirms(run({ tampered: { status: 422, body: { error: 'bad signature' } } }))
  })

  for (const [name, privilege, code] of NEVER)
    it(`FP X5: the actor's privilege is ${name}`, () =>
      rejects(run({ p: parties(privilege) }), code))
  it('FP X5: `system_bob` is judged by its declaration, never its handle', () => {
    const as = (privilege: PersonaPrivilege): Parties => ({
      ...parties(),
      actor: { personaHandle: 'system_bob', privilege },
    })
    rejects(run({ handle: 'system_bob', p: as(OPAQUE) }), 'persona_privilege_opaque')
    confirms(run({ handle: 'system_bob', p: as(member('t-a')) }))
  })
  it('FP X5: the victim persona is undeclared', () => {
    const victim = { personaHandle: 'owner', privilege: OPAQUE }
    rejects(run({ p: { ...parties(), victim } }), 'persona_privilege_opaque')
  })
  it("FP: a declared privilege is not the wire's persona", () => {
    const actor = { personaHandle: 'someone-else', privilege: member('t-a') }
    rejects(run({ p: { ...parties(), actor } }), 'scope_replay_arm_other_persona')
    const victim = { personaHandle: 'someone-else', privilege: member('t-b') }
    rejects(run({ p: { ...parties(), victim } }), 'victim_persona_unbound')
  })
  it('FP: a link the victim issued and shared is a grant', () => {
    rejects(run({ issuance: { who: 'owner' } }), 'scope_replay_arm_other_persona')
  })
  it('FP: the value was issued for the target itself', () => {
    rejects(run({ issuance: { send: { doc: 'd-vic7' } } }), 'same_tenant_and_scope_not_replay')
    rejects(run({ sourceDoc: 'd-vic7' }), 'same_tenant_and_scope_not_replay')
  })
  it('FP: the altered value is accepted, so nothing verifies it', () => {
    const tampered = { status: 200, body: { id: 'd-vic7', title: 't' } }
    rejects(run({ tampered }), 'scope_replay_tamper_not_refused')
    rejects(
      run({ tampered: { status: 500, body: { error: 'x' } } }),
      'scope_replay_tamper_not_refused',
    )
  })
  it('FP: the tampered arm differs from the replay in more than the value', () => {
    const tampered = { headers: { 'x-extra': '1' } }
    rejects(run({ tampered }), 'scope_replay_tamper_not_isolated')
    const same = { target: `/api/files/d-vic7/raw?sig=${SIGNED}` }
    rejects(run({ tampered: same }), 'scope_replay_tamper_not_isolated')
  })
  it('FP: the actor sent the value itself, or no response issued it', () => {
    const send = { doc: 'd-own1', signed: SIGNED }
    rejects(run({ issuance: { send } }), 'scope_replay_value_not_issued')
    rejects(run({ issuance: { body: { signed: 'other' } } }), 'scope_replay_value_not_issued')
  })
  it('FP clean twin: the target refuses the replayed value', () => {
    rejects(run({ replay: denied }), 'probe_not_served')
  })
})

describe('adaptParserCacheDiff: cache_primed', () => {
  const target = '/api/files/d-vic7/summary'
  const plain = { id: 'd-vic7', title: 't' }
  const leaked = { id: 'd-vic7', memo: SECRET }
  type Name = 'low' | 'plant' | 'anon' | 'peer' | 'withheld' | 'prime' | 'probe'
  function run(over: Partial<Record<Name, Partial<Req>>> = {}, who = parties()) {
    const read = (as: string | null, body: unknown): Req => ({ who: as, target, status: 200, body })
    const base: readonly (readonly [Name, Req])[] = [
      ['low', read(ACTOR, plain)],
      ['plant', plant],
      ['anon', { ...read(null, { error: 'login' }), status: 401 }],
      ['peer', { ...read('peer', null), ...denied }],
      ['withheld', read(ACTOR, plain)],
      ['prime', read('owner', leaked)],
      ['probe', read(ACTOR, leaked)],
    ]
    const { p, arm } = seal(base.map(([k, r]) => [k, { ...r, ...over[k] }] as const))
    const e: ParserCacheDiffEvidence = {
      family: 'parser_cache_differential',
      mode: 'cache_primed',
      ...who,
      control: { kind: 'peer_denied', ctrl: arm.peer, tenancy: 'cross_tenant' },
      premises: [],
      withheld: arm.withheld,
      prime: arm.prime,
      disclosure: secretMint(arm.plant, arm.low, arm.probe, arm.anon),
    }
    return adaptParserCacheDiff(e, p)
  }

  it("TP: the actor is served the victim's secret only after the victim's own read", () => {
    confirms(run())
  })
  for (const [name, privilege, code] of NEVER)
    it(`FP X5: the actor's privilege is ${name}`, () => rejects(run({}, parties(privilege)), code))
  it('FP clean twin: a per-principal cache key keeps the secret from the actor', () => {
    rejects(run({ probe: { body: plain } }), 'exposure_unread')
  })
  it('FP: the actor was served the secret before any prime, so no cache carried it', () => {
    rejects(run({ withheld: { body: leaked } }), 'cache_secret_before_prime')
  })
  it('FP: a server error before the prime never shows the secret was withheld', () => {
    rejects(run({ withheld: { status: 503 } }), 'cache_withheld_unanswered')
  })
  it('FP: the prime is not the victim, another target, or never served the secret', () => {
    rejects(run({ prime: { who: ACTOR } }), 'cache_arm_other_persona')
    rejects(run({ prime: { target: '/api/files/d-vic7/audit' } }), 'cache_prime_other_target')
    rejects(run({ prime: { body: plain } }), 'cache_prime_omits_secret')
  })
})

describe('adaptParserCacheDiff: framing_differential', () => {
  const canonicalPath = '/api/files/d-vic7/raw'
  const doubled = '/api//files/d-vic7/raw'
  interface Case {
    readonly probe?: Pick<Req, 'target' | 'headers'>
    readonly canonical?: Partial<Req>
    readonly between?: Req
    readonly who?: Parties
  }
  function run(c: Case = {}) {
    const framed = c.probe ?? { target: doubled }
    const read = (who: string | null, body: unknown): Req => ({ who, ...framed, status: 200, body })
    const { p, arm } = seal([
      ['low', read(ACTOR, { id: 'd-vic7' })],
      ['plant', plant],
      ['peer', { ...read('peer', null), ...denied }],
      ['canonical', { who: ACTOR, target: canonicalPath, ...denied, ...c.canonical }],
      ['between', c.between ?? { ...plant, who: 'owner', target: '/api/ping', method: 'GET' }],
      ['probe', read(ACTOR, { id: 'd-vic7', memo: SECRET })],
      ['anon', { ...read(null, { error: 'login' }), status: 401 }],
    ] as const)
    const disclosure = secretMint(arm.plant, arm.low, arm.probe, arm.anon)
    const otherWrites = c.between === undefined ? [] : [arm.between.fact.exchangeId]
    const e: ParserCacheDiffEvidence = {
      family: 'parser_cache_differential',
      mode: 'framing_differential',
      ...(c.who ?? parties()),
      control: { kind: 'peer_denied', ctrl: arm.peer, tenancy: 'cross_tenant' },
      premises: [],
      canonical: arm.canonical,
      probe: arm.probe,
      effect: { kind: 'read_disclosure', disclosure: { ...disclosure, otherWrites } },
    }
    return adaptParserCacheDiff(e, p)
  }

  it('TP: another spelling of the denied canonical path serves the secret', () => {
    confirms(run())
    confirms(run({ probe: { target: '/api/%66iles/d-vic7/raw' } }))
  })
  it('TP: one added header turns the denied request into a served one', () => {
    const headers = { 'x-forwarded-prefix': '/internal' }
    confirms(run({ probe: { target: canonicalPath, headers } }))
  })
  it("FP X5: the actor's privilege is undeclared", () => {
    rejects(run({ who: parties(OPAQUE) }), 'persona_privilege_opaque')
  })
  it('FP: a different resource, or two changed headers, is no framing contrast', () => {
    rejects(run({ probe: { target: '/api/files/d-pub1/raw' } }), 'framing_contrast_unproven')
    const headers = { 'x-a': '1', 'x-b': '2' }
    rejects(run({ probe: { target: canonicalPath, headers } }), 'framing_contrast_unproven')
  })
  it('FP clean twin: the canonical request is served as well', () => {
    const canonical = { status: 200, body: { id: 'd-vic7', memo: SECRET } }
    rejects(run({ canonical }), 'framing_canonical_not_denied')
  })
  it('FP: the victim shared the resource between the denial and the probe', () => {
    const between: Req = {
      who: 'owner',
      method: 'POST',
      target: '/api/files/d-vic7/shares',
      send: { with: ACTOR },
      status: 200,
      body: { ok: true },
    }
    rejects(run({ between }), 'framing_window_intruded')
  })
})

/** Corpus pins: a whole raw ledger and the adapter evidence, every arm cited as `{ "arm": <exchange id> }`. */
describe('lkd-w0d-persona-privilege-adapters-fp corpus pins', () => {
  interface Pin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
    readonly ledger: readonly RawFactExchangeInput[]
    readonly evidence: { readonly family: string }
  }
  const { personaAdapterPins: pins } = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/lkd-w0d-persona-privilege-adapters-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { personaAdapterPins: readonly Pin[] }
  const settle = (pin: Pin): CausalAdapterEvaluation => {
    const { p, arms } = project(pin.ledger)
    const cited = (id: unknown): CustodyArm => {
      const arm = arms.find(a => a.fact.exchangeId === id)
      assert.ok(arm, `${pin.id}: uncited arm ${String(id)}`)
      return arm
    }
    const resolve = (v: unknown): unknown => {
      if (Array.isArray(v)) return v.map(resolve)
      if (v === null || typeof v !== 'object') return v
      // A citation is `{ arm: <id> }`; an observed viewer baseline's `arm` is itself one.
      if ('arm' in v && typeof v.arm === 'string') return cited(v.arm)
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolve(x)]))
    }
    const e = resolve(pin.evidence)
    return pin.evidence.family === 'cryptographic_scope_replay'
      ? adaptCryptoScopeReplay(e as CryptoScopeReplayEvidence, p)
      : adaptParserCacheDiff(e as ParserCacheDiffEvidence, p)
  }
  for (const pin of pins)
    it(pin.id, () => {
      const r = settle(pin)
      assert.deepEqual({ confirmed: r.confirmed, reason: reasonOf(r) }, pin.expected)
      assert.equal(pin.side === 'tp', r.confirmed)
    })
})

describe('temporal_revocation: the causal adapter that replaced the V8 family', () => {
  function run(over: { readonly replay?: Partial<Req>; readonly after?: Partial<Req> } = {}) {
    const data: Req = { who: 'g0', target: '/api/me', status: 200, body: { id: 'u-1', plan: 'p' } }
    const settings: Req = { ...data, target: '/api/settings' }
    const unauth = { status: 401, body: { error: 'login' } }
    const { p, arm } = seal([
      ['anon', { ...data, who: null, ...unauth }],
      ['own', data],
      ['served', settings],
      [
        'revoke',
        {
          who: 'g0',
          method: 'POST',
          target: '/api/logout',
          send: {},
          status: 200,
          body: { ok: true },
        },
      ],
      ['after', { ...settings, ...unauth, ...over.after }],
      ['replay', { ...data, ...over.replay }],
    ])
    const e: TemporalRevocationEvidence = {
      family: 'temporal_revocation',
      credentialAblation: { kind: 'single_atom' },
      revoke: arm.revoke,
      effectWitness: {
        kind: 'served_then_denied',
        servedBefore: arm.served,
        deniedAfter: arm.after,
      },
      postRevokeReplay: arm.replay,
      revocationScope: { kind: 'credential_revoke', revocation: 'logout', loginRepeat: null },
      control: { kind: 'anon_denied', ctrl: arm.anon },
      effect: {
        kind: 'read_replay_post_revoke',
        ownBefore: arm.own,
        replay: arm.replay,
        otherWrites: [],
      },
      premises: [],
    }
    return adaptTemporalRevocation(e, p)
  }
  it('TP: a revoked session still reads its own data', () => confirms(run()))
  it('FP clean twin: the revoked session is refused everywhere', () => {
    rejects(run({ replay: { status: 401, body: { error: 'login' } } }), 'probe_not_served')
  })
  it('FP: the revocation never took effect, or only lost one grant', () => {
    rejects(run({ after: { status: 200, body: { id: 'u-1' } } }), 'revocation_effect_unwitnessed')
    rejects(run({ after: denied }), 'revocation_effect_authz_only')
  })
  it('naming the adapter codes admits no new lead', () => {
    for (const code of ['revocation_effect_authz_only', 'replay_precedes_effect'])
      assert.equal(classifyKernelRejectCode(code), 'inconclusive')
  })
})

describe('economic_conservation: the live race-twin path (unchanged)', () => {
  const { c23Pins } = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-concurrency-conservation-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { c23Pins: UniversalImpactPin[] }
  const live = () => {
    const pin = c23Pins.find(x => x.id === 'live-overlapping-burst-settled-lost-update')
    assert.ok(pin)
    return structuredClone(pin.request)
  }
  const judge = (request: UniversalImpactPin['request']) =>
    evaluateUniversalImpact(brandWitnessed(request) as never)

  it('TP: a settled overlapping burst loses an update', () => {
    assert.equal(judge(live()).confirmed, true)
  })
  it('FP clean twin: the burst conserves exactly what the serial twin did', () => {
    const request = live()
    const { serialTwin, concurrentBurst } = request.input as unknown as Record<
      'serialTwin' | 'concurrentBurst',
      Record<'after' | 'afterConfirm', { responseBody: unknown }>
    >
    for (const k of ['after', 'afterConfirm'] as const)
      concurrentBurst[k].responseBody = serialTwin[k].responseBody
    const v = judge(request)
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'burst_conserved'])
  })
})
