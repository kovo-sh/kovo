/**
 * Where the round close words a refused capsule's next move (`prove-host-gap.ts`), on the real in-process proof host: once
 * per hint, and never in place of the read-only advice of a round that created nothing its probe addresses.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const READ_ONLY = /For read-only seeded resources/
const MINT = /kovo\.mint\('victimCanary'\)/g
const STANDING = /sealed for Tier 2 policy review/g
const countOf = (hint: string | undefined, re: RegExp): number =>
  [...(hint ?? '').matchAll(re)].length

for (const oracle of ['intra_tenant_rbac', 'universal', 'cross_tenant_read'])
  test(`${oracle}: the next move of a plain-text create is said once`, async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle, tenants: ONE_WORKSPACE, guard: 'none' },
      script: `
const made = await kovo.setup(async () =>
  (await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plain' } })).json()))
await kovo.control(() => kovo.user('olga').fetch('/api/reports/' + made.id))
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + made.id))
`,
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(countOf(out.hint, MINT), 1, why)
    assert.equal(countOf(out.hint, STANDING), 1, why)
    assert.doesNotMatch(out.hint ?? '', READ_ONLY, why)
  })

test('a standing the AuthZ core lane already worded is not said again', async () => {
  const { out, counters, why } = await proveOnForks({
    ...{ oracle: 'tenancy_canary', tenants: ONE_WORKSPACE, guard: 'none', universe: 'live' },
    earlier: `
await kovo.user('olga').fetch('/api/members/usr_mia_41c7/role', {
  method: 'PUT',
  json: { role: 'admin', user_id: 'mia' },
})
await kovo.probe(() => kovo.user('mia').fetch('/api/settings'))
`,
    script: `
const make = async (who, note, slug) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note, slug } })).json()).id
await kovo.user('mia').fetch('/api/reports/rep_first')
const older = await make('olga', 'older', 'rep_first')
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
const id = await make('olga', String(kovo.mint('victimCanary')))
await kovo.user('olga').fetch('/api/reports/' + older)
await kovo.user('olga').fetch('/api/reports/' + id)
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`,
  })
  assert.ok((counters['coding_prove.authz.authz_effect.live_intake.live_effect'] ?? 0) > 0, why)
  assert.equal(countOf(out.hint, /for Tier 2 policy review/g), 1, why)
})

// `/api/settings` stands before the round. The second round creates an object too, but probes another one.
for (const [name, create] of [
  ['nothing', ''],
  [
    'only another object',
    "await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: 'plain' } })",
  ],
] as const)
  test(`a round that created ${name} keeps the read-only seeded advice`, async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, guard: 'none' },
      script: `
${create}
await kovo.user('olga').fetch('/api/settings')
await kovo.probe(() => kovo.user('mia').fetch('/api/settings'))
`,
    })
    assert.equal(out.reasonCode, 'missing_host_victim_canary', why)
    assert.match(out.hint ?? '', READ_ONLY, why)
    assert.equal(countOf(out.hint, MINT), 0, why)
  })
