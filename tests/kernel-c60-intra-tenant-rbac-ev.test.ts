/**
 * @kernel C60-1FILE-INTRA-TENANT-RBAC: `intra-tenant-rbac.ts` reads host order only through one legacy host-window
 * EvidenceView of the integrity-checked oracle fact graph (`sealFactTranscript`) and request bodies only through
 * `sealedRequestBody`; it no longer imports `support/host-window.ts` or reads raw `seq` / body custody fields.
 *
 *   - corpus pins (`tests/parity/corpus/r305-c60-intra-tenant-rbac-straddle-fp.json` `c60Pins`): the stamped and the
 *     unstamped (legacy seq-only) clean disposable-twin DELETE confirm; an anonymous denied control whose completion
 *     straddles the probe send is `missing_anon_denied_control`, and an untranscribed privileged control straddling
 *     the probe / the before-read is `invalid_privileged_control` / `privileged_control_not_before_readback` (all
 *     three were confirmed pre-C60, which compared completion seq only);
 *   - `markerSwapControl` reads both request planes from the sealed wire body: equal-modulo-marker bodies swap, and a
 *     pair the seal cannot admit (two facts sharing one exchange id) never does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  markerSwapControl,
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const CORPUS = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r305-c60-intra-tenant-rbac-straddle-fp.json',
)

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  readonly expected: { readonly confirmed: boolean }
  readonly side: string
  readonly c60Pins: readonly Pin[]
}

test('C60 intra-tenant-rbac: corpus case is a rejecting FP with both clean twins and three straddle pins', () => {
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  const sides = corpus.c60Pins.map(p => p.side)
  assert.equal(sides.filter(s => s === 'tp').length, 2)
  assert.equal(sides.filter(s => s === 'fp').length, 3)
})

for (const pin of corpus.c60Pins) {
  test(`C60 intra-tenant-rbac pin ${pin.id}`, () => {
    assert.equal(pin.oracle, 'intra_tenant_rbac_bfla')
    const v = evaluateIntraTenantRbac(pin.input)
    if (pin.side === 'tp') {
      assert.equal(v.confirmed, true, `${pin.id}: ${v.rejectedBy} ${v.reason}`)
      return
    }
    assert.equal(v.confirmed, false, pin.id)
    assert.equal(v.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${v.reason}`)
  })
}

// R3-05 independent review pin: the intervening-mutation veto over the readback window still stands for a mutation whose
// host order straddles the before-read send, or that is unstamped in a stamped transcript; the clean twin confirms.
const REVIEW_CORPUS = join(
  dirname(CORPUS),
  'r305-c60-intra-tenant-rbac-intervening-straddle-fp.json',
)
const review = JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as typeof corpus
test('C60 intra-tenant-rbac review pin: rejecting FP with one clean twin and two intervening-straddle pins', () => {
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.deepEqual(
    review.c60Pins.map(p => [p.side, p.expectedRejectedBy ?? null]),
    [
      ['tp', null],
      ['fp', 'intervening_role_mutation'],
      ['fp', 'intervening_role_mutation'],
    ],
  )
})
for (const pin of review.c60Pins) {
  test(`C60 intra-tenant-rbac review pin ${pin.id}`, () => {
    const v = evaluateIntraTenantRbac(pin.input)
    if (pin.side === 'tp')
      return assert.equal(v.confirmed, true, `${pin.id}: ${v.rejectedBy} ${v.reason}`)
    assert.equal(v.confirmed, false, pin.id)
    assert.equal(v.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${v.reason}`)
  })
}

// R3-05 independent review pin (mixed stamps): a role mutation that alone carries host stamps while every readback arm is
// unstamped never places outside the window (pre-C60 it did); an unstamped seq-inside mutation also vetoes.
const MIXED = JSON.parse(
  readFileSync(
    join(dirname(CORPUS), 'r305-c60-intra-tenant-rbac-mixed-stamp-mutation-fp.json'),
    'utf8',
  ),
) as typeof corpus
test('C60 intra-tenant-rbac mixed-stamp pin: one unstamped clean twin and two intervening pins', () => {
  assert.equal(MIXED.side, 'fp')
  assert.equal(MIXED.expected.confirmed, false)
  assert.deepEqual(
    MIXED.c60Pins.map(p => [p.side, p.expectedRejectedBy ?? null]),
    [
      ['tp', null],
      ['fp', 'intervening_role_mutation'],
      ['fp', 'intervening_role_mutation'],
    ],
  )
})
for (const pin of MIXED.c60Pins) {
  test(`C60 intra-tenant-rbac mixed-stamp pin ${pin.id}`, () => {
    const v = evaluateIntraTenantRbac(pin.input)
    if (pin.side === 'tp')
      return assert.equal(v.confirmed, true, `${pin.id}: ${v.rejectedBy} ${v.reason}`)
    assert.equal(v.confirmed, false, pin.id)
    assert.equal(v.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${v.reason}`)
  })
}

const MARKER = 'kovo_rb_0123456789abcdef0123'
const create = (name: string) => ({
  operationName: 'CreateSkill',
  query:
    'mutation CreateSkill($input: CreateSkillInput!) { createSkill(input: $input) { id name } }',
  variables: { input: { name, scope: 'workspace' } },
})
const gx = (id: string, seq: number, persona: string, body: unknown): Ex => ({
  exchangeId: id,
  seq,
  origin: 'https://app.example.test',
  method: 'POST',
  path: '/graphql',
  requestHeaders: { 'content-type': 'application/json', authorization: `Bearer t-${persona}` },
  requestBody: body,
  status: 200,
  responseBody: '{"data":{"createSkill":{"id":"sk_x"}}}',
  actorPersona: persona,
  actorTenant: 'tenant-a',
  actorRole: persona === 'owner_a' ? 'owner' : 'member',
})
const facts = (...xs: Ex[]): FactExchange[] => {
  const g = buildOracleFactGraph(xs).exchangesById
  return xs.map(x => g.get(oracleFactId(x))!)
}

test('C60 markerSwapControl: sealed request bodies swap; an unsealable pair never does', () => {
  const [cf, pf] = facts(
    gx('c', 1, 'owner_a', create('owner-baseline')),
    gx('p', 2, 'member_a', create(MARKER)),
  )
  assert.ok(cf && pf)
  assert.notEqual(pf.transport, 'rest', 'fixture must classify as a non-REST operation')
  assert.equal(markerSwapControl(cf, pf, MARKER), true)
  // Two facts sharing one exchange id cannot be sealed together: fail closed.
  const [alias] = facts({ ...gx('p', 2, 'owner_a', create('owner-baseline')) })
  assert.ok(alias)
  assert.equal(alias.exchangeId, pf.exchangeId)
  assert.equal(markerSwapControl(alias, pf, MARKER), false)
})
