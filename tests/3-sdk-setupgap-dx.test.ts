/**
 * Setup-phase guidance of the Prove SDK (Rung 1, `$0`; real prove host, broker and kernel over a loopback app):
 *   - the documented CSRF write runs verbatim: one `csrf` binding, record in `kovo.setup`, one write per arm, open for
 *     policy review on the vulnerable build and rejected on the clean twin;
 *   - `kovo.users.<personaId>` sends as that persona; an id of no persona fails before any request.
 * Stringified `undefined` / `NaN` segments keep `fetch()` semantics: `tests/prove-literal-path-segments.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { CSRF_WRITE_RECIPE } from '../src/server/verify/coding-prove/sdk-docs-recipes.ts'
import { csrfItemsHarness as harness } from './helpers/csrf-items-harness.ts'
import { strictTypeDiagnostics } from '../scripts/lib/flash-dx-eval-graders.mts'

describe('the documented CSRF write', () => {
  it('type-checks and is printed with its rules on the forms page', () => {
    assert.deepEqual(strictTypeDiagnostics(CSRF_WRITE_RECIPE), [])
    const page = renderProveSdkDocs().find(d => d.file === '04-dom-and-forms.md')?.markdown ?? ''
    assert.ok(page.includes(CSRF_WRITE_RECIPE))
    const text = page.replace(/\s+/g, ' ')
    assert.match(text, /Create prerequisite records in `kovo\.setup`/)
    assert.match(text, /`token_absent`.*`session_expired`.*nothing is sent/)
    assert.match(
      text,
      /exactly ONE state-changing request in each of `kovo\.control` \/ `kovo\.probe`/,
    )
    assert.match(text, /`kovo\.user\('<id>'\)`/)
  })

  it('runs verbatim on the vulnerable twin: the write is left open for policy review', async t => {
    const { prove, wire } = await harness(t, false)
    const out = await prove(CSRF_WRITE_RECIPE)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(wire.filter(line => line.startsWith('tok-b PATCH /api/items/it_')).length, 1)
  })

  it('runs verbatim on the clean twin: the refused write rejects', async t => {
    const { prove, wire } = await harness(t, true)
    const out = await prove(CSRF_WRITE_RECIPE)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
    assert.equal(wire.filter(line => line.startsWith('tok-b PATCH /api/items/it_')).length, 1)
  })
})

describe('kovo.users.<personaId>', () => {
  for (const [name, expr] of [
    ['a static read passes preflight', 'kovo.users.alice'],
    ['a computed read resolves in the round', "(kovo.users as any)[['ali', 'ce'].join('')]"],
  ] as const)
    it(`${name} and sends as that persona`, async t => {
      const { prove, wire } = await harness(t, false)
      const out = await prove(`await kovo.probe(() => ${expr}.fetch('/api/items/1'))`)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.ok(wire.includes('tok-a GET /api/items/1'), wire.join('\n'))
    })

  for (const [name, expr, says] of [
    ['a static read, at preflight', 'kovo.users.allice', /kovo\.user\("<id>"\)/],
    [
      'a computed read, in the round',
      "(kovo.users as any)[['alli', 'ce'].join('')]",
      /kovo\.personas ids: alice, bob, anonymous/,
    ],
  ] as const)
    it(`an id of no persona, ${name}: refused before any request`, async t => {
      const { prove, wire } = await harness(t, false)
      const out = await prove(`await kovo.probe(() => ${expr}.fetch('/api/items/1'))`)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', says)
      assert.ok(!wire.some(line => line.includes('/api/items')), wire.join('\n'))
    })
})
