/**
 * recall-66d7218b66 (QA bug-hunt 52df5ae00): the `auth_bypass` resource-selector veto must not depend on response size.
 * A query- or body-carried bypass flag whose probe response is a list past the registered 4096-node / depth-16 walk
 * budget confirmed only when the list was small: past the budget every added pair read as a selector. The whole-text
 * witness clears an added value the response text cannot hold (or a short / literal value whose key it cannot hold),
 * and keeps rejecting a selector the response answers past the budget (row 2000, as the row-17 S7-N19 pin).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { KERNEL_JSON_WALK_MAX_NODES } from '../src/server/kernel/support/bounded-json-walk.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const base = {
  method: 'GET',
  route: '/api/ops/users',
  pathAndQuery: '/api/ops/users',
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  requestHeaders: { accept: 'application/json', 'user-agent': 'kovo' },
} as const
const control: ControlLegitimacyExchange = { ...base, id: 'ctl', status: 401, body: '{}' }

const usersBody = (rows: number, at: Record<number, Record<string, unknown>> = {}): string =>
  JSON.stringify({
    users: Array.from({ length: rows }, (_, i) => ({
      id: `u${i + 1}`,
      email: `user${i + 1}@example.test`,
      active: true,
      ...at[i],
    })),
    page: 1,
  })
// 1500 rows x 4 entries walks past the node budget; 3 rows stays inside it.
const LARGE = 1500
assert.ok(LARGE * 5 > KERNEL_JSON_WALK_MAX_NODES)

const verdict = (
  probe: Partial<ControlLegitimacyExchange>,
  ctl: ControlLegitimacyExchange = control,
) => {
  const prb: ControlLegitimacyExchange = { ...base, id: 'prb', status: 200, body: '{}', ...probe }
  return assertLegitimateControl({
    spec,
    control: ctl,
    probe: prb,
    allEntries: [ctl, prb],
    requireAnonymousAblation: true,
  })
}

test('@kernel recall-66d7218b66: a query-carried bypass flag confirms on a large list as on a small one', () => {
  for (const rows of [3, LARGE]) {
    for (const q of ['bypass=1', 'debug=true', 'access=granted-override']) {
      const res = verdict({ pathAndQuery: `/api/ops/users?${q}`, body: usersBody(rows) })
      assert.equal(res.ok, true, `${q} over ${rows} rows: ${res.reason}`)
    }
  }
})

test('@kernel recall-66d7218b66: a body-carried bypass field confirms on a large list', () => {
  const post = { ...control, method: 'POST', requestJson: {} }
  const res = verdict(
    { method: 'POST', requestJson: { internal: true }, body: usersBody(LARGE) },
    { ...post, requestJson: undefined },
  )
  assert.equal(res.ok, true, res.reason)
})

test('@kernel recall-66d7218b66 clean twin: a selector the large response answers past the walk budget still rejects', () => {
  const cases: Array<[string, Partial<ControlLegitimacyExchange>]> = [
    // a loose value answered as any leaf at row 2000
    ['query pair', { pathAndQuery: '/api/ops/users?email=USER1400@example.test' }],
    // a JSON-escaped value: the text witness compares escaped forms
    ['query pair', { pathAndQuery: `/api/ops/users?handle=${encodeURIComponent('a"b\\c')}` }],
    // a short value whose leaf key the response carries
    ['query pair', { pathAndQuery: '/api/ops/users?page=1' }],
    ['body field', { method: 'POST', requestJson: { id: 'u77' } }],
  ]
  for (const [label, delta] of cases) {
    const body = usersBody(LARGE, { 900: { handle: 'a"b\\c' } })
    const ctl = delta.method ? { ...control, method: delta.method } : control
    const res = verdict({ ...delta, body }, ctl)
    assert.equal(res.ok, false, `${label} ${delta.pathAndQuery ?? ''}`)
    assert.match(res.reason, new RegExp(`resource-selector ${label}`))
  }
})

test('@kernel recall-66d7218b66 clean twin: a final-sigma selector past the budget still rejects (char-local fold)', () => {
  // The leaf `"\nΣ"` trims to `Σ` (lower `σ`), but in the response text the escaped `\n` precedes it, so a context-
  // sensitive `toLowerCase` of the whole text yields the final form `ς`: only the char-local fold keeps the witness.
  for (const rows of [3, LARGE]) {
    const body = usersBody(rows, { 1: { tag: '\nΣ' } })
    const res = verdict({ pathAndQuery: `/api/ops/users?tag=${encodeURIComponent('Σ')}`, body })
    assert.equal(res.ok, false, `${rows} rows`)
    assert.match(res.reason, /resource-selector query pair/)
  }
})

test('@kernel recall-66d7218b66 clean twin: an unserializable response past the budget fails closed', () => {
  const json = {
    users: Array.from({ length: LARGE }, (_, i) => ({ id: `u${i}`, n: 1, a: true })),
    big: 10n,
  }
  const res = verdict({ pathAndQuery: '/api/ops/users?bypass=1', json, body: undefined })
  assert.equal(res.ok, false)
  assert.match(res.reason, /resource-selector \(unwalked response\)/)
})
