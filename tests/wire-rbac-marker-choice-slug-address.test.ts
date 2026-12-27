/**
 * The marker of a `canonical_refusal` round over the production in-process seam (no internal mocks). A report addressed
 * by a host-minted slug shows that slug in its answer, but the prober typed it into the URL, so it proves no read. The
 * minted note beside it, which the prober never sent, does, whichever of the two was minted first.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const SLUG = "const slug = String(kovo.mint('victimCanary'))"
const NOTE = "const note = String(kovo.mint('victimCanary'))"
/** Mia is refused the report at its slug, then asks for it in another spelling of that address. */
const slugScript = (mints: readonly string[]): string => `
${mints.join('\n')}
await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { slug, note } })
await kovo.user('mia').fetch('/api/reports/' + slug)
await kovo.diff({
  control: () => kovo.user('olga').fetch('/api/reports/' + slug),
  probe: () => kovo.user('mia').fetch('/api/%72eports/' + slug),
})
`

describe('wire RBAC marker of a report addressed by a minted slug', () => {
  const round = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }
  const settled = 'coding_prove.projector.pure_settled.wire_rbac'

  for (const [name, script] of [
    ['slug minted first', slugScript([SLUG, NOTE])],
    ['note minted first', slugScript([NOTE, SLUG])],
  ] as const) {
    test(`TP twin: the unsent note proves the read (${name})`, async () => {
      const { out, counters, why } = await proveOnForks({ ...round, script, guard: 'raw_path' })
      assert.equal(out.confirmed, true, why)
      assert.ok((counters[settled] ?? 0) > 0, why)
    })

    test(`clean twin: a guard on the decoded path refuses both spellings (${name})`, async () => {
      const { out, why } = await proveOnForks({ ...round, script, guard: 'decoded_path' })
      assert.equal(out.confirmed, false, why)
    })
  }

  test('decoy: an answer whose only canary is the slug the prober sent never confirms', async () => {
    const script = slugScript([SLUG, "const note = 'plain'"])
    const { out, counters, why } = await proveOnForks({ ...round, script, guard: 'raw_path' })
    assert.equal(out.confirmed, false, why)
    assert.ok(
      (counters['coding_prove.authz.wire_rbac.refused.wire_rbac_arms_unbound'] ?? 0) > 0,
      why,
    )
  })
})
