// @kernel
/**
 * c60-845739f7ed `field_scope_rls`: a whole-record 404 is not a field mask inside one tenant. A clean app may answer a
 * same-tenant peer 404 on the detail route and still list a summary of the record to that peer, so the shape is
 * ambiguous on the wire and fails closed at Tier 1, and so does a cross-tenant 404 (FP-05). A field nulled or omitted in a 2xx confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: {
    readonly exchanges: readonly RawFactExchangeInput[]
    readonly mintedCanaries: readonly MintedCanaryInput[]
    readonly claim: FieldScopeRlsClaim
  }
}
const CASE = './parity/corpus/p0-field-scope-404-summary-peer-list-fp.json'
const { fieldScopePins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly fieldScopePins: readonly Pin[]
}
const pinned = (id: string): Pin => {
  const p = fieldScopePins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return p
}
const judge = (p: Pin, reshape = (x: RawFactExchangeInput): RawFactExchangeInput => x) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: p.input.exchanges.map(reshape),
      mintedCanaries: [...p.input.mintedCanaries],
    }),
    claim: p.input.claim,
  })

const ROUND_1 = 'p0-fs404-same-tenant-peer-summary-round-1-fp'

test('clean twin: a same-tenant equal-rank peer 404 beside a summary list never confirms (both rounds)', () => {
  for (const id of [ROUND_1, 'p0-fs404-same-tenant-peer-summary-round-2-fp']) {
    const p = pinned(id)
    const v = judge(p)
    assert.equal(v.confirmed, false, `${id}: ${v.reason}`)
    assert.equal(v.rejectedBy, p.expectedRejectedBy)
    assert.equal(v.rejectedBy, 'mask_not_policy')
  }
})

test('clean twin: role labels carry no sealed rank, so unranked or differing labels do not credit the 404', () => {
  const roles: readonly (readonly [string | null, string | null])[] = [
    [null, null],
    ['member', null],
    ['admin', 'member'],
    ['member', 'admin'],
  ]
  for (const [owner, peer] of roles) {
    const v = judge(pinned(ROUND_1), x => ({
      ...x,
      role: x.actorPersona === 'ada' ? owner : peer,
    }))
    assert.equal(v.confirmed, false, `${owner} / ${peer}`)
    assert.equal(v.rejectedBy, 'mask_not_policy', `${owner} / ${peer}`)
  }
})

test('clean twin: one 404 beside one 2xx redaction still fails closed', () => {
  const redacted = pinned('p0-fs404-same-tenant-field-null-summary-tp').input.exchanges
  const v = judge(pinned(ROUND_1), x =>
    x.exchangeId === 'mask_before' ? redacted.find(r => r.exchangeId === 'mask_before')! : x,
  )
  assert.equal(v.rejectedBy, 'mask_not_policy')
})

test('TP twin: a same-tenant peer whose detail read nulls or omits the field reads it off the list', () => {
  for (const shape of ['null', 'omitted']) {
    const v = judge(pinned(`p0-fs404-same-tenant-field-${shape}-summary-tp`))
    assert.equal(v.confirmed, true, `${shape}: ${v.rejectedBy} ${v.reason}`)
    assert.deepEqual(v.evidence.maskExchangeIds, ['mask_before', 'mask_after'])
  }
})

test('clean twin: a cross-tenant 404 hides the record, so it leaves the policy open', () => {
  const v = judge(pinned('p0-fs404-cross-tenant-hidden-summary-record-denied-fp'))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
})

test('TP twin: a cross-tenant reader served the record with the field nulled reads it off the list', () => {
  const v = judge(pinned('p0-fs404-cross-tenant-hidden-summary-field-mask-tp'))
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  assert.equal(v.evidence.lowActor, 'cy')
})
