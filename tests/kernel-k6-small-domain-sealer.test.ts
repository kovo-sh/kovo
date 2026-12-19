/**
 * @kernel
 * K6: the id-addressed `small_domain_transition` request at the kernel facade (`kernel.evaluateCausalProof` ->
 * `settleCausalProofRequest` -> the evaluator's `smallDomainStage`). A boolean / enum / small-integer flip of an entity a
 * strictly outranking same-tenant owner created confirms only when the actor was served while the outranking peer, an
 * anonymous caller and a third-tenant outsider were all wire-denied the same request, the owner's whole reads (with the
 * required re-read) bracket the probe, and the sealed ledger holds no unnamed write in any window (the write group is
 * derived from the ledger, never trusted from the request). Every clean twin below rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  CausalProofRequest,
  SmallDomainTransitionCausalRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { SmallDomainTarget } from '../src/server/kernel/causal/transition-value.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import {
  causalCapsuleClaimsOf,
  isKisCausalCapsule,
} from '../src/server/verify/replay/kis-causal-capsule.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const ITEM = '/api/items/it-1'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const BASE = { id: 'it-1', title: 'quarterly', archived: false, status: 'open', priority: 1 }
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const createItem: Raw = {
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: '{"title":"quarterly"}',
  ...res(201, BASE),
}
const readItem = (over: Record<string, unknown> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...res(200, { ...BASE, ...over }),
})
const patchBy = (who: string | null, body: Record<string, unknown>, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: ITEM,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...res(status, status < 300 ? { ...BASE, ...body } : { error: 'denied' }),
})

interface Twin {
  readonly body?: Record<string, unknown>
  readonly target?: SmallDomainTarget
  readonly after?: Record<string, unknown>
  readonly probeStatus?: number
  readonly anonStatus?: number
  readonly outsiderStatus?: number
  /** Steps recorded between the owner re-read and the probe (never named by the request). */
  readonly between?: readonly Step[]
  /** The principal of the outranking denied peer's write (default: a distinct admin). */
  readonly peerWho?: string
}

const ARCHIVED: SmallDomainTarget = {
  kind: 'field',
  fieldPath: key('archived'),
  domain: { kind: 'boolean' },
}

/** create, anon, outsider, ownerBefore, re-read, [between], member, admin, scope twin, probe, ownerAfter. */
function request(t: Twin = {}): SmallDomainTransitionCausalRequest {
  const body = t.body ?? { archived: true }
  const steps: readonly Step[] = [
    ['create', createItem],
    ['anon', patchBy(null, body, t.anonStatus ?? 401)],
    ['outsider', patchBy('outsider', body, t.outsiderStatus ?? 403)],
    ['before', readItem()],
    ['check', readItem()],
    ...(t.between ?? []),
    ['member', patchBy('member', body, 403)],
    ['admin', patchBy(t.peerWho ?? 'admin', body, 403)],
    // C108: the viewer's own refused read of the item (the actor scope twin), recorded BEFORE the probe.
    ['twin', { ...readItem(), requestHeaders: plane('viewer'), ...res(403, { error: 'denied' }) }],
    ['probe', patchBy('viewer', body, t.probeStatus ?? 200)],
    ['after', readItem(t.after ?? body)],
  ]
  const ledger = withPeerSelfSuccess(
    steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
  )
  const [field] = Object.keys(body)
  assert.ok(field !== undefined)
  return {
    family: 'small_domain_transition',
    ledger,
    premises: [],
    probe: 'probe',
    control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'admin' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: t.target ?? ARCHIVED,
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: key(field) },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
    },
  }
}

const settle = (req: CausalProofRequest): CausalProofFacadeResult =>
  createKernel().evaluateCausalProof(req)
const confirms = (r: CausalProofFacadeResult) => {
  assert.equal(r.ok, true, JSON.stringify(r.ok ? null : r.unsat))
  assert.equal(r.family, 'small_domain_transition')
}
const rejects = (r: CausalProofFacadeResult): string => {
  assert.equal(r.confirmed, false)
  assert.equal(r.ok, false)
  if (r.ok) throw new Error('unreachable')
  const u = r.unsat
  const reason = 'cause' in u ? `obligation:${u.code}` : u.reason
  return `${r.rejectCode}:${reason}`
}

describe('K6 small-domain transition sealer (kernel.evaluateCausalProof)', () => {
  test('TP: a viewer served a boolean flip an outranking peer, anon and outsider were denied', () => {
    confirms(settle(request()))
  })

  test('TP: an enum transition and a small-integer transition confirm on the same custody', () => {
    confirms(
      settle(
        request({
          body: { status: 'closed' },
          target: {
            kind: 'field',
            fieldPath: key('status'),
            domain: { kind: 'enum', members: ['open', 'closed', 'held'] },
          },
        }),
      ),
    )
    confirms(
      settle(
        request({
          body: { priority: 3 },
          target: {
            kind: 'field',
            fieldPath: key('priority'),
            domain: { kind: 'small_integer', min: 0, max: 5 },
          },
        }),
      ),
    )
  })

  test('the request is a well-shaped KIS capsule whose claims name the probe, owner and controls', () => {
    const req = request()
    assert.equal(isKisCausalCapsule(JSON.parse(JSON.stringify(req))), true)
    assert.deepEqual(causalCapsuleClaimsOf(req), {
      probe: 'probe',
      anchor: 'create',
      controls: ['admin', 'twin', 'outsider'],
      anonControls: ['anon'],
    })
    const single = { ...req, effect: { ...req.effect, stability: { kind: 'single_read' } } }
    assert.equal(isKisCausalCapsule(single), false)
  })

  test('clean twin: the actor itself is denied (no served probe)', () => {
    assert.equal(
      rejects(settle(request({ probeStatus: 403 }))),
      'causal_boundary_uncontrolled:probe_not_served',
    )
  })

  test('clean twin: the owner after-read shows no state change', () => {
    assert.equal(
      rejects(settle(request({ after: { archived: false } }))),
      'causal_effect_unwitnessed:obligation:effect_no_delta',
    )
  })

  test('clean twin: an anonymous caller may make the same write', () => {
    assert.equal(
      rejects(settle(request({ anonStatus: 200 }))),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
  })

  test('clean twin: a third-tenant outsider may make the same write', () => {
    assert.equal(
      rejects(settle(request({ outsiderStatus: 200 }))),
      'causal_boundary_uncontrolled:control_not_denied:not_denied',
    )
  })

  test('clean twin: an undeclared owner self-write inside the window (derived from the ledger)', () => {
    const selfWrite: Step = ['owner_write', patchBy('owner', { archived: true }, 200)]
    assert.equal(
      rejects(settle(request({ between: [selfWrite] }))),
      'causal_effect_unwitnessed:obligation:effect_window_intruded',
    )
    // Declaring it changes nothing: the declared group is a floor, never a ceiling.
    const declared = request({ between: [selfWrite] })
    const effect = { ...declared.effect, otherWrites: ['owner_write'] }
    assert.equal(settle({ ...declared, effect }).ok, false)
  })

  test('clean twin: an undeclared redirect-answered read (invite redemption) poisons the window', () => {
    const redeem: Raw = {
      method: 'GET',
      pathAndQuery: '/api/invites/qv7nzkrwtpxhmbs/accept/',
      requestHeaders: plane('viewer'),
      status: 302,
      responseHeaders: { location: '/app/' },
      responseBody: '',
    }
    assert.equal(
      rejects(settle(request({ between: [['redeem', redeem]] }))),
      'causal_effect_unwitnessed:obligation:effect_window_intruded',
    )
  })

  test('clean twin: a missing stability re-read is malformed (single read or uncited arm)', () => {
    const req = request()
    const single = JSON.parse(
      JSON.stringify({ ...req, effect: { ...req.effect, stability: { kind: 'single_read' } } }),
    ) as SmallDomainTransitionCausalRequest
    assert.equal(rejects(settle(single)), 'causal_spec_malformed:stability_unread')
    const uncited = {
      ...req,
      effect: { ...req.effect, stability: { kind: 're_read', arm: 'nope' } },
    }
    assert.equal(
      rejects(settle(uncited as SmallDomainTransitionCausalRequest)),
      'causal_spec_malformed:arm_uncited',
    )
  })

  test('clean twin: a missing field and a value outside the declared domain never confirm', () => {
    const missing: SmallDomainTarget = {
      kind: 'field',
      fieldPath: key('pinned'),
      domain: { kind: 'boolean' },
    }
    assert.equal(
      rejects(settle(request({ target: missing }))),
      'causal_effect_unwitnessed:before_field_unread',
    )
    const narrow: SmallDomainTarget = {
      kind: 'field',
      fieldPath: key('status'),
      domain: { kind: 'enum', members: ['open', 'held'] },
    }
    assert.equal(
      rejects(settle(request({ body: { status: 'closed' }, target: narrow }))),
      'causal_effect_unwitnessed:after_outside_domain',
    )
  })

  test('clean twin: the outranking denied peer is the owner itself (maker-checker alias)', () => {
    assert.equal(
      rejects(settle(request({ peerWho: 'owner' }))),
      'causal_boundary_uncontrolled:obligation:peer_is_owner',
    )
  })

  test('clean twin: an otherWrites id outside the sealed ledger is malformed', () => {
    const req = request()
    const effect = { ...req.effect, otherWrites: ['ghost'] }
    assert.equal(rejects(settle({ ...req, effect })), 'causal_spec_malformed:arm_uncited')
  })
})

/** R3-05: every `r305-k6-small-domain-*` corpus case (auto-discovered) settles its sealer pins at the facade. */
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const K6_CASES = readdirSync(CORPUS).filter(f => /^r305-k6-small-domain-.*\.json$/.test(f))
interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: string
    readonly reason?: string
  }
}
test('at least one K6 corpus case is discovered', () => assert.ok(K6_CASES.length >= 1))
for (const file of K6_CASES)
  describe(`R3-05 K6 corpus sealer pins (${file})`, () => {
    const corpus = JSON.parse(readFileSync(new URL(file, CORPUS), 'utf8')) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
      readonly causalSealerPins: readonly SealerPin[]
    }
    test('a rejecting FP case covering the sealer, with a TP twin and a rejecting FP pin', () => {
      assert.equal(`${corpus.id}.json`, file)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(
        corpus.covers.files.includes('src/server/kernel/causal/adapters/causal-request-sealer.ts'),
      )
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp' && p.expected.confirmed))
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp' && !p.expected.confirmed))
    })
    for (const pin of corpus.causalSealerPins)
      test(`${pin.side} ${pin.id}`, () => {
        const r = settle(pin.request)
        assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
        if (pin.expected.rejectCode !== undefined)
          assert.equal(
            rejects(r).replace(':obligation:', ':'),
            `${pin.expected.rejectCode}:${pin.expected.reason}`,
          )
      })
  })
