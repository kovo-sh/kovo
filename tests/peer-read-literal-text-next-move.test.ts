/**
 * The hint an agent gets after the recorded miss: one member creates an object with plain text, an equal of the same
 * workspace reads it, nobody signed in is refused. The review refuses such a round for want of the owner's data, so the
 * answer must name the way out (`kovo.mint('victimCanary')` in the create). Real in-process proof host on loopback forks.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()
const script = (note: string): string => `
const made = await kovo.setup(async () =>
  (await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: ${note} } })).json()))
await kovo.control(m => kovo.user('olga').fetch('/api/reports/' + m.id))
await kovo.probe(m => kovo.user('mia').fetch('/api/reports/' + m.id))
`
const NEXT_MOVE = /kovo\.mint\('victimCanary'\)/
for (const oracle of ['intra_tenant_rbac', 'universal', 'cross_tenant_read'])
  test(`${oracle}: a peer read of plain text names the canary as the next move`, async () => {
    const { out, rows, why } = await proveOnForks({
      oracle,
      script: script("'classified'"),
      tenants: ONE_WORKSPACE,
      guard: 'none',
    })
    const refusals = rows
      .map(r => thinWireEffectOf(r.snapshot, { runId: 'stored', port: { kind: 'wire_only' } }))
      .map(s => (s.kind === 'refused' ? s.reason : s.kind))
    assert.equal(out.confirmed, false, why)
    assert.deepEqual(refusals, ['wire_read_lacks_counterparty_data'], why)
    assert.match(out.hint ?? '', NEXT_MOVE)
  })

// Following that advice works today: the same script with a mint is stored as a live effect the review reads.
for (const oracle of ['intra_tenant_rbac', 'universal', 'cross_tenant_read'])
  test(`control, ${oracle}: the same read of a planted canary is a live effect for the review`, async () => {
    const { out, rows, why } = await proveOnForks({
      oracle,
      script: script("String(kovo.mint('victimCanary'))"),
      tenants: ONE_WORKSPACE,
      guard: 'none',
    })
    const kinds = rows.map(
      r => thinWireEffectOf(r.snapshot, { runId: 'stored', port: { kind: 'wire_only' } }).kind,
    )
    assert.equal(out.confirmed, false, why)
    assert.ok(kinds.includes('live_effect'), `${kinds} ${out.reasonCode} ${out.hint}`)
  })
