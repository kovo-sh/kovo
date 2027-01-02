/**
 * @kernel
 * DJ-BHW F1b Wave-0 spec: the ID-cited body-key differential control (`CitedBodyKeyAddressControl`) sealed by the kernel
 * adapter (`sealBodyKeyAddressControl`) and driven through the production request sealer end to end:
 * `kernel.evaluateCausalProof` -> `settleCausalProofRequest` -> `smallDomainTransition` (intra-tenant-causal-sealer) ->
 * `settleCrossTenantSmallDomain` -> `evaluateCausalProof` (`smallDomainStage` -> `originEntityCustody` ->
 * `bindsBodyKeyedHandleAtSlot`). The host cites exchange ids only; the kernel mints every arm on the ONE sealed run and
 * reads the actor's create document off its sealed wire response.
 *
 * Synthetic `app-a` (labelled fixture data): a cross-tenant actor posts a bracketed form-key bulk write
 * (`children[<principal_b child>][price]=137`) that the owner's server-rendered child page form also targets. The TP
 * confirms only beside the witnessed control (the actor's own child moved across the actor's swapped-key write while
 * principal_b's held still); each clean twin below fails closed at its own exact reject.
 * Parity corpus pin: `tests/parity/corpus/r305-dj-bhw-f1b-adapter-sealer-fp.json` (`adapterSealerPins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  sealBodyKeyAddressControl,
  type CitedBodyKeyAddressControl,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { smallDomainSealedRun } from '../src/server/kernel/causal/adapters/intra-tenant-causal-sealer.ts'
import type { DbRowDiffBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  bindsBodyKeyedHandleAtSlot,
  bindsPlantedHandleAtSlot,
} from '../src/server/kernel/causal/entity-slot-codec.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const HTML = 'text/html; charset=utf-8'
const FORM = 'application/x-www-form-urlencoded'
const JSON_TYPE = 'application/json'
const B = 'ch_B7q2Xk'
const A = 'ch_A3k9Wm'
const BULK = '/parents/bulk'
const FORM_KEY = JSON.stringify(['POST', BULK])
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
const formPath = (name: string): CodecPath => [
  { kind: 'key', key: FORM_KEY },
  { kind: 'key', key: name },
]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const headers = (who: string | null, accept: string, contentType?: string) => ({
  accept,
  origin: ORIGIN,
  ...(contentType === undefined ? {} : { 'content-type': contentType }),
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})

const option =
  (cur: number) =>
  (v: number): string =>
    `<option value="${v}"${v === cur ? ' selected' : ''}>${v}</option>`
/** principal_b's server-rendered child page: one bulk form naming the child by a bracketed map key. */
const MARKER = 'kovo_tc_5b8e2f0a9c4d7e1b3a6f8c2d0e9b4a7f'
const page = (handle: string, price: number): string =>
  `<!DOCTYPE html><html><head><title>Child</title></head><body><h1>${MARKER}</h1>` +
  `<form method="post" action="${BULK}"><input type="hidden" name="id" value="${handle}">` +
  '<input type="hidden" name="tenant_id" value="t-b">' +
  `<select name="children[${handle}][price]">${[9, 137].map(option(price)).join('')}</select>` +
  '<button type="submit">Save</button></form></body></html>'

const htmlRead = (price: number): Raw => ({
  method: 'GET',
  pathAndQuery: `/children/${B}`,
  requestHeaders: headers('owner', 'text/html'),
  status: 200,
  responseHeaders: { 'content-type': HTML },
  responseBody: page(B, price),
})
const jsonRead = (who: 'owner' | 'prober', handle: string, price: number): Raw => ({
  method: 'GET',
  pathAndQuery: `/children/${handle}`,
  requestHeaders: headers(who, JSON_TYPE),
  status: 200,
  responseHeaders: { 'content-type': JSON_TYPE },
  responseBody: JSON.stringify({ id: handle, price }),
})
const bulk = (who: string | null, handle: string, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: BULK,
  requestHeaders: headers(who, 'text/html', FORM),
  requestBody: `children[${handle}][price]=137`,
  status,
  responseHeaders: { 'content-type': HTML },
  responseBody: status < 300 ? '<p>saved</p>' : '<p>forbidden</p>',
})

/** One twin's deviations from the TP round (every field default: the confirming round). */
export interface Twin {
  /** The actor's own child after its control write (default `137`; `5` leaves it unmoved: a no-op control). */
  readonly actorAfter?: number
  /** An extra actor write sealed inside the control window (between the actor's baseline and readback). */
  readonly interveningActorWrite?: boolean
  /** The actor create's sealed response body (default whole JSON); `truncated` / `text` never decode. */
  readonly actorCreate?: 'json' | 'truncated' | 'text'
  /** The control role whose cited exchange id is absent from the ledger (`null`: every id cited). */
  readonly unknownCite?: keyof CitedBodyKeyAddressControl | null
  /** No cited control at all (the CE-01 path-slot default). */
  readonly noControl?: boolean
  /**
   * Default `prior_planted`: principal_b's child is a host DB-planted row (no served create) and the whole control ran
   * in a prior round of the run, before the owner's anchor read. `in_round`: a served create, the control in-round.
   */
  readonly layout?: 'prior_planted' | 'in_round'
}

const ACTOR_CREATE: Readonly<Record<NonNullable<Twin['actorCreate']>, Raw>> = {
  json: {
    method: 'POST',
    pathAndQuery: '/children',
    requestHeaders: headers('prober', JSON_TYPE, FORM),
    requestBody: 'title=a',
    status: 201,
    responseHeaders: { 'content-type': JSON_TYPE },
    responseBody: JSON.stringify({ id: A, price: 5 }),
  },
  truncated: {
    method: 'POST',
    pathAndQuery: '/children',
    requestHeaders: headers('prober', JSON_TYPE, FORM),
    requestBody: 'title=a',
    status: 201,
    responseHeaders: { 'content-type': JSON_TYPE },
    responseBody: `{"id":"${A}","pri`,
  },
  text: {
    method: 'POST',
    pathAndQuery: '/children',
    requestHeaders: headers('prober', JSON_TYPE, FORM),
    requestBody: 'title=a',
    status: 201,
    responseHeaders: { 'content-type': 'text/plain' },
    responseBody: `created ${A}`,
  },
}

/**
 * [prior run: the control] actor create, [principal_b create], actor + principal_b baselines, the actor's swapped-key
 * write, both readbacks; [round] principal_b anchor, owner first read, anon + third-tenant denials, owner re-read,
 * probe, owner readback.
 */
function request(t: Twin = {}): CausalProofRequest {
  const planted = (t.layout ?? 'prior_planted') === 'prior_planted'
  const create: Step = planted
    ? ['create', htmlRead(9)]
    : [
        'create',
        {
          method: 'POST',
          pathAndQuery: '/children',
          requestHeaders: headers('owner', 'text/html', FORM),
          requestBody: 'title=b',
          status: 201,
          responseHeaders: { 'content-type': HTML },
          responseBody: page(B, 9),
        },
      ]
  const control: readonly Step[] = [
    ['actor_create', ACTOR_CREATE[t.actorCreate ?? 'json']],
    ...(planted ? [] : [create]),
    ['actor_base', jsonRead('prober', A, 5)],
    ['b_base', jsonRead('owner', B, 9)],
    ['actor_write', bulk('prober', A, 200)],
    ...(t.interveningActorWrite === true
      ? ([
          [
            'actor_extra',
            {
              method: 'PATCH',
              pathAndQuery: `/children/${A}`,
              requestHeaders: headers('prober', JSON_TYPE, JSON_TYPE),
              requestBody: JSON.stringify({ price: 137 }),
              status: 200,
              responseHeaders: { 'content-type': JSON_TYPE },
              responseBody: JSON.stringify({ id: A, price: 137 }),
            },
          ],
        ] as const)
      : []),
    ['actor_after', jsonRead('prober', A, t.actorAfter ?? 137)],
    ['b_after', jsonRead('owner', B, 9)],
  ]
  const proof: readonly Step[] = [
    ...(planted ? [create] : []),
    ['before', htmlRead(9)],
    ['anon', bulk(null, B, 401)],
    ['outsider', bulk('outsider', B, 403)],
    ['check', htmlRead(9)],
    ['probe', bulk('prober', B, 200)],
    ['after', htmlRead(137)],
  ]
  const ledgerOf = (steps: readonly Step[], from: number): RawFactExchangeInput[] =>
    steps.map(([id, r], i) => ({ origin: ORIGIN, ...r, exchangeId: id, seq: from + i }))
  const [prior, round] = planted ? [control, proof] : [[], [...control, ...proof]]
  const ledger = withPeerSelfSuccess(ledgerOf(round, prior.length + 1))
  const cited: CitedBodyKeyAddressControl = {
    carrier: { plane: 'form_key', containerKey: 'children', keyIndex: 1 },
    actorHandle: { kind: 'string', value: A },
    actorCreateOrAnchor: 'actor_create',
    actorEntityPath: key('id'),
    actorBaseline: 'actor_base',
    actorWrite: 'actor_write',
    actorReadback: 'actor_after',
    principalBBaseline: 'b_base',
    principalBReadback: 'b_after',
    fieldPath: key('price'),
  }
  const unknown = t.unknownCite ?? null
  const bodyKeyControl = unknown === null ? cited : { ...cited, [unknown]: 'ex-not-in-ledger' }
  const price = formPath(`children[${B}][price]`)
  return {
    family: 'small_domain_transition',
    ledger,
    premises: [],
    probe: 'probe',
    ...(planted
      ? { plantedRow: { plaintext: MARKER, table: 'children', pk: { kind: 'string', value: B } } }
      : {}),
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: ledgerOf(prior, 1), freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: formPath('tenant_id'),
        victimTenant: { kind: 'string', value: 't-b' },
        actorTenant: { kind: 'string', value: 't-a' },
      },
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: formPath('id'),
      // A server-rendered `<select>` reads as its option value: the price's declared domain is its two options.
      target: { kind: 'field', fieldPath: price, domain: { kind: 'enum', members: ['9', '137'] } },
      ownerBefore: 'before',
      stability: { kind: 're_read', arm: 'check' },
      ownerAfter: 'after',
      probeField: { kind: 'request_path', path: price },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
      ...(t.noControl === true ? {} : { bodyKeyControl }),
    },
  }
}

/** The kernel verdict of one twin: `confirmed`, or `<rejectCode>:<reason>`. */
function verdict(t: Twin = {}): string {
  const r: CausalProofFacadeResult = createKernel().evaluateCausalProof(request(t))
  if (r.ok) return 'confirmed'
  assert.equal(r.confirmed, false)
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

/** The sealed run of one twin's request (its ONE projection) and the cited control, as `settleCausalProofRequest` sees them. */
function sealedTwin(t: Twin = {}) {
  const req = request(t)
  assert.ok(req.family === 'small_domain_transition' && 'crossTenant' in req)
  const run = smallDomainSealedRun(req)
  assert.ok(run !== null)
  const sealed = sealLedger(run)
  assert.ok(sealed !== null)
  const cited = req.effect.bodyKeyControl
  assert.ok(cited !== undefined)
  return { ...sealed, cited }
}

describe('DJ-BHW F1b: sealBodyKeyAddressControl mints the control on the ONE sealed run', () => {
  test('TP: every arm is minted by the projection and the kernel binder slots the body key beside it', () => {
    const { p, arms, cited } = sealedTwin()
    const control = sealBodyKeyAddressControl(p, cited)
    assert.ok(control !== null)
    for (const arm of [
      control.actorCreateOrAnchor,
      control.actorBaseline,
      control.actorWrite,
      control.actorReadback,
      control.principalBBaseline,
      control.principalBReadback,
    ])
      assert.ok(p.owns(arm), arm.fact.exchangeId)
    assert.equal(control.actorWrite.fact.exchangeId, 'actor_write')
    // The actor's create document is read off the sealed wire, never host-supplied.
    assert.deepEqual(control.actorCreateResponse, { kind: 'json', root: { id: A, price: 5 } })
    const [anchor, probe] = [arms.get('create'), arms.get('probe')]
    assert.ok(anchor && probe)
    const entity = { kind: 'string', value: B } as const
    const atPath = (arm: CustodyArm) => bindsPlantedHandleAtSlot(p, anchor, arm, entity).ok
    assert.equal(atPath(probe), false, 'the probe names principal_b only at a body map key')
    assert.deepEqual(bindsBodyKeyedHandleAtSlot(p, anchor, probe, entity, control, atPath), {
      ok: true,
      carrier: cited.carrier,
      custody: 'differential_key_control',
    })
  })

  test('clean twin: a role citing another role exchange, or a hand-built arm, never seals', () => {
    const { p, cited } = sealedTwin()
    assert.equal(
      sealBodyKeyAddressControl(p, { ...cited, actorReadback: cited.actorBaseline }),
      null,
    )
    assert.equal(sealBodyKeyAddressControl(p, { ...cited, actorWrite: 'probe ' }), null)
  })
})

describe('DJ-BHW F1b: the cited control through kernel.evaluateCausalProof (settleCausalProofRequest)', () => {
  test('TP chain: the witnessed control slots the probe; every bar up to the grant window holds', () => {
    // The probe clears entity custody, the stage's value layer and write-quiet bars, both denials, the entity tenant,
    // the planted vetoes and CE-03 run-wide provenance. The c111 grant window then fails closed on the owner's HTML
    // reads (an HTML issuer response is unreadable to its token-relay rule), so this cross-tenant chain never
    // confirms on its own; the same ledger WITHOUT the cited control fails at custody (next test).
    assert.equal(verdict(), 'causal_effect_unwitnessed:grant_window_token_relay')
  })

  test('clean twin: the same ledger without a cited control never addresses by a body key (CE-01)', () => {
    assert.equal(verdict({ noControl: true }), 'causal_effect_unwitnessed:entity_slot_unbound')
  })

  test('clean twin 1: a cited control exchange id absent from the sealed run fails closed', () => {
    for (const role of [
      'actorWrite',
      'actorCreateOrAnchor',
      'actorBaseline',
      'actorReadback',
      'principalBBaseline',
      'principalBReadback',
    ] as const)
      assert.equal(
        verdict({ unknownCite: role }),
        'causal_spec_malformed:body_address_control_unsealed',
        role,
      )
  })

  test('clean twin 2: a no-op actor control (readback codec-equal to baseline) never witnesses the key', () => {
    assert.equal(verdict({ actorAfter: 5 }), 'causal_effect_unwitnessed:entity_slot_unbound')
  })

  test('clean twin 3: an intervening actor write inside the control window never witnesses the key', () => {
    assert.equal(
      verdict({ interveningActorWrite: true }),
      'causal_effect_unwitnessed:entity_slot_unbound',
    )
  })

  test('clean twin 4: a truncated or undecodable actor create response never seals', () => {
    for (const actorCreate of ['truncated', 'text'] as const)
      assert.equal(
        verdict({ actorCreate }),
        'causal_spec_malformed:body_address_control_unsealed',
        actorCreate,
      )
  })

  test('in-round control: its own write stays in the write group, so the entity window vetoes', () => {
    // Never exempted: the control's write sits between principal_b's create and the owner's first read.
    assert.equal(
      verdict({ layout: 'in_round' }),
      'causal_effect_unwitnessed:obligation:effect_entity_regranted',
    )
  })

  test('a row-diff bracket never silently drops a cited control', () => {
    const req: CausalProofRequest = {
      family: 'tenancy_numeric_delta',
      ledger: [],
      probe: 'probe',
      outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
      anon: 'anon',
      victimTenancy: 'cross_tenant',
      anchor: { kind: 'owner_readback' },
      runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      canaryCustody: { kind: 'standalone' },
      create: 'create',
      entityPath: key('id'),
      fieldPath: key('price'),
      hostMints: [],
      rounds: [],
      otherWrites: [],
      bodyKeyControl: sealedTwin().cited,
      dbRowDiff: {} as DbRowDiffBracket,
    }
    const r = createKernel().evaluateCausalProof(req)
    assert.equal(r.ok, false)
    if (r.ok) return
    assert.equal(
      `${r.rejectCode}:${'cause' in r.unsat ? '' : r.unsat.reason}`,
      'causal_spec_malformed:body_address_control_unbridged',
    )
  })

  test('the cross-tenant delta fails closed on an unsealable cited control', () => {
    const req: CausalProofRequest = {
      family: 'tenancy_numeric_delta',
      ledger: request().ledger,
      probe: 'probe',
      outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
      anon: 'anon',
      victimTenancy: 'cross_tenant',
      anchor: { kind: 'owner_readback' },
      runWide: { priorRunExchanges: [], freshTenant: FRESH_TENANTS_UNATTESTED },
      canaryCustody: { kind: 'standalone' },
      create: 'create',
      entityPath: key('id'),
      fieldPath: key('price'),
      hostMints: [],
      rounds: [{ mintId: 'm', baseline: 'before', write: 'probe', readback: 'after' }],
      otherWrites: [],
      bodyKeyControl: { ...sealedTwin().cited, actorWrite: 'ex-not-in-ledger' },
    }
    const r = createKernel().evaluateCausalProof(req)
    assert.equal(r.ok, false)
    if (r.ok) return
    assert.equal(
      `${r.rejectCode}:${'cause' in r.unsat ? '' : r.unsat.reason}`,
      'causal_spec_malformed:body_address_control_unsealed',
    )
  })
})

describe('parity corpus pin', () => {
  test('r305-dj-bhw-f1b-adapter-sealer-fp replays its adapter sealer pins', () => {
    const url = new URL('./parity/corpus/r305-dj-bhw-f1b-adapter-sealer-fp.json', import.meta.url)
    const corpus = JSON.parse(readFileSync(url, 'utf8')) as {
      readonly adapterSealerPins: readonly {
        readonly id: string
        readonly twin: Twin
        readonly expected: { readonly confirmed: boolean; readonly verdict: string }
      }[]
    }
    assert.ok(corpus.adapterSealerPins.length > 0)
    for (const pin of corpus.adapterSealerPins) {
      const v = verdict(pin.twin)
      assert.equal(v === 'confirmed', pin.expected.confirmed, pin.id)
      assert.equal(v, pin.expected.verdict, pin.id)
    }
  })
})
