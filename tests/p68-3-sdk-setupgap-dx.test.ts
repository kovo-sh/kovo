/**
 * Setup-phase guidance of the Prove SDK (Rung 1, `$0`; real prove host, broker and kernel over a loopback app):
 *   - the documented CSRF write runs verbatim: token and record in `kovo.setup`, one write per arm, open for
 *     policy review on the vulnerable build and rejected on the clean twin;
 *   - `kovo.users.<personaId>` fails before any request and names `kovo.user("<id>")`.
 * Stringified `undefined` / `NaN` segments keep `fetch()` semantics: `tests/prove-literal-path-segments.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { CSRF_WRITE_RECIPE } from '../src/server/verify/coding-prove/sdk-docs-recipes.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { strictTypeDiagnostics } from '../scripts/lib/flash-dx-eval-graders.mts'

/** Items behind a per-session CSRF token; the clean build also checks the owner. */
async function harness(t: TestContext, clean: boolean) {
  const items = new Map<string, { id: string; name: string; by: string }>()
  const wire: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const by = String(req.headers['x-session'] ?? '')
    const path = req.url ?? '/'
    wire.push(`${by} ${req.method} ${path}`)
    if (by === '') return reply(401, { error: 'unauthorized' })
    const token = by === 'tok-a' ? 'f0e1d2c3b4' : '94a5b6c7d8'
    if (path === '/api/csrf') return reply(200, { token })
    if (req.method !== 'GET' && req.headers['x-csrf-token'] !== token)
      return reply(403, { error: 'csrf' })
    if (req.method === 'POST') {
      const item = {
        id: `it_${items.size}c41e07b9d2`,
        name: String(JSON.parse(raw).name ?? ''),
        by,
      }
      items.set(item.id, item)
      return reply(201, item)
    }
    const item = items.get(path.split('/').at(-1) ?? '')
    if (item === undefined || (clean && item.by !== by)) return reply(404, { error: 'not_found' })
    if (req.method === 'PATCH') item.name = String(JSON.parse(raw).name)
    reply(200, item)
  })
  const persona = (sid: string, tenant: string) => ({
    ...{ headers: { 'x-session': sid }, tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { alice: persona('tok-a', 'tenant-a'), bob: persona('tok-b', 'tenant-b') },
  })
  t.after(() => rt.dispose())
  const prove = (script: string) =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  return { prove, wire }
}

describe('the documented CSRF write', () => {
  it('type-checks and is printed with its rules on the forms page', () => {
    assert.deepEqual(strictTypeDiagnostics(CSRF_WRITE_RECIPE), [])
    const page = renderProveSdkDocs().find(d => d.file === '04-dom-and-forms.md')?.markdown ?? ''
    assert.ok(page.includes(CSRF_WRITE_RECIPE))
    const text = page.replace(/\s+/g, ' ')
    assert.match(text, /CSRF token and create prerequisite records in `kovo\.setup`/)
    assert.match(
      text,
      /exactly ONE state-changing request in each of `kovo\.control` \/ `kovo\.probe`/,
    )
    assert.match(text, /`kovo\.user\('<id>'\)`/)
  })

  it('runs verbatim on the vulnerable build: the write is left open for policy review', async t => {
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
  for (const [name, key, says] of [
    ['a static read, at preflight', '.alice', /not keyed by persona id: kovo\.user\("<id>"\)/],
    ['a computed read, in the round', "[['ali', 'ce'].join('')]", /kovo\.user\("alice"\)/],
  ] as const)
    it(`${name}: refused before any request, naming kovo.user("<id>")`, async t => {
      const { prove, wire } = await harness(t, false)
      const out = await prove(`const users = kovo.users as any
        await kovo.probe(() => ${key === '.alice' ? 'kovo.users' : 'users'}${key}.fetch('/api/items/1'))`)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.match(out.hint ?? '', says)
      assert.ok(!wire.some(line => line.includes('/api/items')), wire.join('\n'))
    })
})
