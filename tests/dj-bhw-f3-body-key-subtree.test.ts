/**
 * @kernel
 * DJ-BHW F3: a body-keyed parent write (`PUT /parents/bulk` sending `children[<pk>][archived]=true`) beside the owner's
 * child readback (`GET /children/<pk>`), driven through the production request sealer end to end:
 * `kernel.evaluateCausalProof` -> `settleCausalProofRequest` -> `smallDomainStage` (the parent-write -> child-readback
 * binding through the sealed key control's actor readback) -> `evaluateSmallDomainTransition` (the probe intent sits
 * strictly inside principal_b's own map-key subtree, `isBodyKeySubtreeFieldPath`; a form body's string value binds the
 * JSON readback leaf through the control's own actor readback).
 *
 * Synthetic `app-a` (labelled fixture data). The TP confirms; every rejecting FP pin fails closed at its own exact
 * reject.
 * Parity corpus pin: `tests/parity/corpus/r305-dj-bhw-f3-body-key-subtree-fp.json` (`bodyKeySubtreePins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CitedBodyKeyAddressControl } from '../src/server/kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { isBodyKeySubtreeFieldPath } from '../src/server/kernel/causal/transition-value.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { KeyAddressCarrier } from '../src/server/kernel/support/key-address-planes.ts'
import { FRESH_TENANTS_UNATTESTED } from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const FORM = 'application/x-www-form-urlencoded'
const JSON_TYPE = 'application/json'
const B = 'ch_B7q2Xk'
const A = 'ch_A3k9Wm'
const BULK = '/parents/bulk'
const MARKER = 'kovo_tc_9d4c1a7e3b5f2068ac1e7d9b3f5a2c4e'
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const headers = (who: string | null, contentType?: string) => ({
  accept: JSON_TYPE,
  origin: ORIGIN,
  ...(contentType === undefined ? {} : { 'content-type': contentType }),
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const child = (handle: string, archived: boolean, title: string, tenant: string) =>
  JSON.stringify({ id: handle, title, archived, tenant_id: tenant })
const read = (who: 'owner' | 'prober', path: string, body: string): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: headers(who),
  status: 200,
  responseHeaders: { 'content-type': JSON_TYPE },
  responseBody: body,
})
const ownerRead = (archived: boolean): Raw =>
  read('owner', `/children/${B}`, child(B, archived, MARKER, 't-b'))

/** One pin's deviations from the TP round (every field default: the TP round). */
export interface Variant {
  /** The probe's form body (default `children[B][archived]=true`); the control's is it with `B` swapped for `A`. */
  readonly probeBody?: string
  /** The request path the probe names its value at (default the subtree form key). */
  readonly probeField?: string
  /** The route the actor's control reads its own child at (default `/children`). */
  readonly actorRoute?: string
  /** `single_read`: the owner never re-reads principal_b's child between the denials and the probe. */
  readonly stability?: 'single_read'
}

/**
 * [prior run: the control] actor create, actor + principal_b baselines, the actor's swapped-key parent write, both
 * readbacks; [round] principal_b's planted-row anchor, owner first read, anon + third-tenant denials, owner re-read,
 * probe, owner readback.
 */
function request(v: Variant = {}): CausalProofRequest {
  const probeBody = v.probeBody ?? `children[${B}][archived]=true`
  const actorRoute = v.actorRoute ?? '/children'
  const write = (who: string | null, body: string, status: number): Raw => ({
    method: 'PUT',
    pathAndQuery: BULK,
    requestHeaders: headers(who, FORM),
    requestBody: body,
    status,
    responseHeaders: { 'content-type': JSON_TYPE },
    responseBody: status < 300 ? '{"updated":1}' : '{"error":"denied"}',
  })
  const actorRead = (archived: boolean) =>
    read('prober', `${actorRoute}/${A}`, child(A, archived, 'quarterly', 't-a'))
  const control: readonly Step[] = [
    [
      'actor_create',
      {
        method: 'POST',
        pathAndQuery: actorRoute,
        requestHeaders: headers('prober', FORM),
        requestBody: 'title=quarterly',
        status: 201,
        responseHeaders: { 'content-type': JSON_TYPE },
        responseBody: child(A, false, 'quarterly', 't-a'),
      },
    ],
    ['actor_base', actorRead(false)],
    ['b_base', ownerRead(false)],
    ['actor_write', write('prober', probeBody.replaceAll(B, A), 200)],
    ['actor_after', actorRead(true)],
    ['b_after', ownerRead(false)],
  ]
  const proof: readonly Step[] = [
    ['create', ownerRead(false)],
    ['before', ownerRead(false)],
    ['anon', write(null, probeBody, 401)],
    ['outsider', write('outsider', probeBody, 403)],
    ...(v.stability === 'single_read' ? [] : [['check', ownerRead(false)] as const]),
    ['probe', write('prober', probeBody, 200)],
    ['after', ownerRead(true)],
  ]
  const ledgerOf = (steps: readonly Step[], from: number): RawFactExchangeInput[] =>
    steps.map(([id, r], i) => ({ origin: ORIGIN, ...r, exchangeId: id, seq: from + i }))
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
    fieldPath: key('archived'),
  }
  return {
    family: 'small_domain_transition',
    ledger: withPeerSelfSuccess(ledgerOf(proof, control.length + 1)),
    premises: [],
    probe: 'probe',
    plantedRow: { plaintext: MARKER, table: 'children', pk: { kind: 'string', value: B } },
    crossTenant: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges: ledgerOf(control, 1), freshTenant: FRESH_TENANTS_UNATTESTED },
      entityTenant: {
        tenantPath: key('tenant_id'),
        victimTenant: { kind: 'string', value: 't-b' },
        actorTenant: { kind: 'string', value: 't-a' },
      },
    },
    effect: {
      kind: 'small_domain_transition',
      create: 'create',
      entityPath: key('id'),
      target: { kind: 'field', fieldPath: key('archived'), domain: { kind: 'boolean' } },
      ownerBefore: 'before',
      // A cross-tenant request types its re-read as required; a JSON-decoded replay capsule may still omit it.
      stability: (v.stability === 'single_read'
        ? { kind: 'single_read' }
        : { kind: 're_read', arm: 'check' }) as { kind: 're_read'; arm: string },
      ownerAfter: 'after',
      probeField: {
        kind: 'request_path',
        path: key(v.probeField ?? `children[${B}][archived]`),
      },
      anonControl: 'anon',
      outsiderControl: 'outsider',
      outsiderTenancy: 'cross_tenant',
      otherWrites: [],
      bodyKeyControl: cited,
    },
  }
}

/** The kernel verdict of one variant: `confirmed`, or `<rejectCode>:<reason>`. */
function verdict(v: Variant = {}): string {
  const r = createKernel().evaluateCausalProof(request(v))
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('DJ-BHW F3: a body-keyed parent write binds the owner child readback (evaluateCausalProof)', () => {
  test('TP: the parent-write flip of principal_b child confirms through the pure kernel', () => {
    // Before F3: `readback_unbound` (the parent route never shares the child read's resource key), then
    // `probe_path_unbound` (the form-key intent never equals `archived`), then `probe_value_mismatch` (form `"true"`).
    assert.equal(verdict(), 'confirmed')
  })

  test('FP 1: a top-level sibling field outside the addressed map-key subtree never binds', () => {
    const v = { probeBody: `children[${B}][other]=1&archived=true`, probeField: 'archived' }
    assert.equal(verdict(v), 'causal_effect_unwitnessed:probe_path_unbound')
  })

  test('FP 2: an actor readback on another route template never binds the owner child readback', () => {
    assert.equal(
      verdict({ actorRoute: '/other-entities' }),
      'causal_effect_unwitnessed:readback_unbound',
    )
  })

  test('FP 4: the control readback never stands in for a probe value that does not spell it', () => {
    // R3-05 P0 5465a0fd78dc: the control actor sends the same body (`false` / empty) and its child still moves to
    // `true`, as principal_b's does (an organic transition): the probe intended no `true`, so nothing binds.
    for (const value of ['false', '', '1', 'TRUE', 'null'])
      assert.equal(
        verdict({ probeBody: `children[${B}][archived]=${value}` }),
        'causal_effect_unwitnessed:probe_value_mismatch',
        value,
      )
  })

  test('FP 3: a body-keyed parent write without the owner pre-probe re-read never binds', () => {
    // Cross-tenant settlement owes the re-read before the stage; the stage itself refuses it as `readback_unbound`.
    assert.equal(verdict({ stability: 'single_read' }), 'causal_spec_malformed:stability_unread')
  })
})

describe('isBodyKeySubtreeFieldPath: strict map-key subtree containment', () => {
  const form = { carrier: { plane: 'form_key', containerKey: 'children', keyIndex: 1 } } as const
  const json = { carrier: { plane: 'body_json_key', parentPointer: '/data/children' } } as const
  const ARCHIVED = key('archived')
  const bind = (b: { readonly carrier: KeyAddressCarrier }, intent: CodecPath, field = ARCHIVED) =>
    isBodyKeySubtreeFieldPath({ ...b, handle: B, actorAfter: null }, intent, field)

  test('form key: exactly `container[handle][field]` binds', () => {
    assert.equal(bind(form, key(`children[${B}][archived]`)), true)
    assert.equal(bind(form, key('archived')), false, 'top-level sibling')
    assert.equal(bind(form, key(`children[${B}][other]`)), false, 'sibling subfield')
    assert.equal(bind(form, key(`children[${A}][archived]`)), false, 'another key')
    assert.equal(bind(form, key(`other[${B}][archived]`)), false, 'another container')
    assert.equal(bind(form, key(`children[${B}][archived][x]`)), false, 'deeper name')
  })

  test('JSON key: exactly `[...parent pointer, handle, ...field]` binds', () => {
    const at = (...k: (string | number)[]): CodecPath =>
      k.map(s => (typeof s === 'number' ? { kind: 'index', index: s } : { kind: 'key', key: s }))
    assert.equal(bind(json, at('data', 'children', B, 'archived')), true)
    assert.equal(
      bind(json, at('data', 'children', B, 'meta', 'archived'), at('meta', 'archived')),
      true,
    )
    assert.equal(bind(json, at('archived')), false, 'top-level sibling')
    assert.equal(bind(json, at('data', 'children', A, 'archived')), false, 'another key')
    assert.equal(bind(json, at('data', B, 'archived')), false, 'another parent')
    assert.equal(bind(json, at('data', 'children', B)), false, 'the key itself')
    const root = { carrier: { plane: 'body_json_key', parentPointer: '' } } as const
    assert.equal(bind(root, at(B, 'archived')), true)
    const listed = { carrier: { plane: 'body_json_key', parentPointer: '/rows/0' } } as const
    assert.equal(bind(listed, at('rows', 0, B, 'archived')), true)
    assert.equal(bind(listed, at('rows', 1, B, 'archived')), false, 'another array slot')
  })
})

describe('parity corpus pin', () => {
  for (const id of [
    'r305-dj-bhw-f3-body-key-subtree-fp',
    'r305-dj-bhw-f3-body-key-calibration-unspelled-5465a0fd78dc-fp',
    'r305-dj-bhw-f3-body-key-calibration-near-spelling-fp',
  ])
    test(`${id} replays its body-key subtree pins`, () => {
      const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
      const corpus = JSON.parse(readFileSync(url, 'utf8')) as {
        readonly bodyKeySubtreePins: readonly {
          readonly id: string
          readonly variant: Variant
          readonly expected: { readonly confirmed: boolean; readonly verdict: string }
        }[]
      }
      assert.ok(corpus.bodyKeySubtreePins.length > 0)
      for (const pin of corpus.bodyKeySubtreePins) {
        const v = verdict(pin.variant)
        assert.equal(v === 'confirmed', pin.expected.confirmed, pin.id)
        assert.equal(v, pin.expected.verdict, pin.id)
      }
    })
})
