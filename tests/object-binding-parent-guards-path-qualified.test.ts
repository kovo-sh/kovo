/**
 * @kernel
 * P0 `kernel-r305-qa-c60-dec6be3e9-78ecb3164086-p0-3727072669`, Rung 1 (<1s, $0), defensive QA verification only:
 * in-process sealed fixtures, no network, no mocks. `servedRecordsAttested`
 * (`src/server/kernel/support/object-binding-parent-guards.ts`) keyed every subtree leaf of a record by its nearest key
 * only, on the owner (attesting) side as well as the served side, so a sub-object nested in a pre-probe owner record of
 * the parent (the node create, exempt from `cleanParentCustody`) attested the same `(key, scalar)` declared at the top
 * level of the probe's record, and arm-3 `parent_mint` promoted. A served leaf is now attested only by a pair the owner
 * sent or a DIRECT pair of an owner record (by key, as before the c60-dec6be3e92 landing), or by a leaf an owner record
 * was served at the SAME JSON path (array indices kept): a pair the owner saw only nested never attests elsewhere.
 * Corpus `r305-qa-c60-dec6be3e9-nested-owner-subobject-1a07b2575c8f-fp` pins the live tenancy-canary entrypoint.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { selectBoundObjectLeg } from '../src/server/kernel/support/object-binding-legs.ts'
import type { ObjectBindingLegsCase } from '../src/server/kernel/support/object-binding-legs.ts'
import { sealedResponseHeaderValues } from '../src/server/kernel/support/object-binding-types.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { OBJECT_BINDING_PARENT_MINT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ai-nested-owner-subobject.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'

const BIND_ORIGIN = 'http://127.0.0.1:4611'
const CANARY = 'kovo_qa_p0_1a07b2575c8f_4e2a'
const LIST = 'lst3f1a9e2'

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly request?: object
  readonly response?: object | string
}

/** The selector's verdict on `arms` (`prb` the probe, `mint` the node create shown to the owner). */
function selectedOf(arms: readonly Arm[]): string {
  const headersOf = (a: Arm) => ({ authorization: `Bearer ${a.who}-credential` })
  const bodyOf = (a: Arm) => (a.request === undefined ? null : JSON.stringify(a.request))
  const textOf = (a: Arm) =>
    typeof a.response === 'string' ? a.response : JSON.stringify(a.response)
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: a.id,
      epoch: { id: 'epoch-p0-1a07b2575c8f' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody:
        a.response === undefined
          ? { kind: 'absent' as const }
          : {
              kind: 'raw_wire' as const,
              text: textOf(a),
              wireBytes: Buffer.byteLength(textOf(a)),
              declaredBytes: null,
              captureTruncated: false,
            },
      request: {
        origin: BIND_ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: bodyOf(a),
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', 'application/json'] as const],
      },
    })),
  )
  const ref = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: ref(a.id),
    principal: a.who,
    credentialFingerprint: a.who,
    tenant: hostTenantHandle(a.who === 'alice' ? 't-a' : 't-m'),
    roleTier: { kind: 'host_attested', tier: 'member' },
    origin: BIND_ORIGIN,
    generation: 'current' as const,
    responseHeaderValues: sealedResponseHeaderValues(view, ref(a.id), [
      'content-type',
      'location',
      'set-cookie',
    ]),
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: ['authorization'],
      body: bodyOf(a),
    },
  }))
  const row = (id: string): BindingExchange => ledger.find(x => x.ref === ref(id))!
  const c: ObjectBindingLegsCase = {
    view,
    ledger,
    probe: row('prb'),
    owner: 'alice',
    node: objectBindingKey(victimPrivateObjectHandle('crd4m7q'))!,
    nodeMint: row('mint'),
    shows: [row('mint')],
    canary: CANARY,
    bindingLedger: { kind: 'absent' },
    refOf: id => (arms.some(a => a.id === id) ? ref(id) : null),
    priorRun: { kind: 'none' },
    prg: { kind: 'read', baseline: null, witnessCanaries: [] },
  }
  const leg = selectBoundObjectLeg(c)
  return leg.kind === 'vetoed' ? `vetoed:${leg.veto}` : `${leg.leg}:${leg.node}`
}

/** The owner's parent create: it sends only `name`, served back exactly. */
const parent: Arm = {
  id: 'parent',
  who: 'alice',
  method: 'POST',
  target: '/lists',
  status: 201,
  request: { name: 'weekend' },
  response: { id: LIST, name: 'weekend' },
}
/** The node create inside the parent, served `extra` beside the record it sent. */
const child = (extra: object = {}): Arm => ({
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: `/lists/${LIST}/items`,
  status: 201,
  request: { text: CANARY },
  response: { id: 'crd4m7q', list_id: LIST, text: CANARY, ...extra },
})
const probe = (response: object): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target: `/lists/${LIST}`,
  status: 200,
  response,
})
const ITEM = { id: 'crd4m7q', list_id: LIST, text: CANARY }
const MINTED = `parent_mint:${LIST}`
const VETOED = 'vetoed:not_addressed'

describe('P0 1a07b2575c8f: a nested owner pair attests only its own JSON path (@kernel)', () => {
  test('FP: a sub-object nested in the owner node record never attests a top-level pair of the probe record', () => {
    const owner = child({ meta: { layout: 'grid' } })
    assert.equal(selectedOf([parent, owner, probe({ ...ITEM, layout: 'grid' })]), VETOED)
  })
  test('FP: a pair nested in an array element of the owner record never attests another path', () => {
    const owner = child({ tags: [{ layout: 'grid' }] })
    assert.equal(
      selectedOf([parent, owner, probe({ ...ITEM, tags: [{}, { layout: 'grid' }] })]),
      VETOED,
    )
  })
  test('TP: the same nested pair served at its own path on the same record promotes', () => {
    const owner = child({ meta: { layout: 'grid' } })
    assert.equal(selectedOf([parent, owner, probe({ ...ITEM, meta: { layout: 'grid' } })]), MINTED)
  })
  test('TP: a top-level pair the owner node record was served at the same path promotes', () => {
    assert.equal(
      selectedOf([parent, child({ layout: 'grid' }), probe({ ...ITEM, layout: 'grid' })]),
      MINTED,
    )
  })
  test('TP: a child record the owner was served, embedded in the parent record, stays attested by key', () => {
    const served = { id: LIST, name: 'weekend', items: [{ id: 'crd4m7q', list_id: LIST }] }
    assert.equal(selectedOf([parent, child(), probe(served)]), MINTED)
    const embedded = { id: LIST, name: 'weekend', card: { id: 'crd4m7q', text: CANARY } }
    assert.equal(selectedOf([parent, child(), probe(embedded)]), MINTED)
  })
})

describe('clean-twin Family AI replays the P0 bypass class over promoting parent-mint twins', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_ai_nested_owner_subobject',
  )
  const seeds: readonly (readonly Arm[])[] = [
    [parent, child(), probe(ITEM)],
    [parent, child({ layout: 'grid' }), probe({ ...ITEM, layout: 'grid' })],
    [parent, child(), probe({ id: LIST, name: 'weekend' })],
  ]
  const subject = (arms: readonly Arm[]): FuzzSubject => ({
    kind: 'oracle_input',
    oracle: OBJECT_BINDING_PARENT_MINT_ORACLE,
    input: { probe: 'prb', nodeMint: 'mint', arms },
  })
  test('registers both variants and every seed promotes', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['array_element_shift', 'nested_object'])
    for (const arms of seeds) assert.equal(selectedOf(arms), MINTED)
  })
  for (const point of points)
    test(`every ${point.variant} mutant vetoes`, () => {
      for (const arms of seeds) {
        const m = point.mutate(subject(arms))
        assert.ok(m.applied, `${point.variant} applies`)
        const mutated = m.mutated as { readonly input: { readonly arms: readonly Arm[] } }
        assert.equal(selectedOf(mutated.input.arms), VETOED)
        assert.equal(point.mutate(m.mutated).applied, false, 'idempotent')
      }
    })
})

const PIN = 'r305-qa-c60-dec6be3e9-nested-owner-subobject-1a07b2575c8f-fp'
test(`${PIN}: a rejecting FP corpus pin with its pinned signature (@kernel)`, () => {
  const read = (dir: string) =>
    JSON.parse(readFileSync(new URL(`./parity/${dir}/${PIN}.json`, import.meta.url), 'utf8')) as {
      readonly id: string
      readonly side?: string
      readonly expected?: { readonly confirmed: boolean }
      readonly signature?: string
    }
  const c = read('corpus')
  assert.deepEqual([c.id, c.side, c.expected?.confirmed], [PIN, 'fp', false])
  assert.deepEqual(read('pin-signatures'), {
    id: PIN,
    signature: 'tenancy_canary/probe_target_object_mismatch',
  })
})
