/**
 * Rung-1 guard (<5s, loopback): `kovo.http` keeps exact `fetch()` semantics for a path segment a script interpolated as
 * `undefined` / `null` / `NaN`. The request reaches the wire verbatim and the untouched kernel judges the app's real
 * answer; the host never refuses it as `sandbox_api_misuse`.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TENANTS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

/** Notes app with no ownership check: only an unknown id answers 404. */
async function harness(t: TestContext) {
  const notes = new Map<string, { id: string; body: string }>()
  const wire: string[] = []
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const path = req.url ?? '/'
    wire.push(`${req.method} ${path}`)
    const reply = (status: number, value: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    if (!TENANTS[String(req.headers['x-session'])]) return reply(401, { error: 'unauthorized' })
    if (req.method === 'POST') {
      const note = { id: `nt_${notes.size}c41e07b9d2`, body: String(JSON.parse(raw).body) }
      notes.set(note.id, note)
      return reply(201, note)
    }
    const note = notes.get(path.split('/').at(-1) ?? '')
    return note ? reply(200, note) : reply(404, { error: 'not_found' })
  }
  const app = await listenDisposable(t, (req, res) => void handle(req, res))
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  t.after(() => rt.dispose())
  const prove = (idExpression: string) =>
    rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `
        const res = await kovo.http('org_a', { method: 'POST', url: '/api/notes', json: { body: kovo.mint('victimCanary') } });
        kovo.bind({ victimSetup: res });
        const created = await res.json();
        await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/api/notes/' + ${idExpression} }) });
      `,
    })
  return { prove, wire }
}

describe('prove literal path segments', () => {
  for (const segment of ['undefined', 'null', 'NaN']) {
    it(`/${segment} reaches the wire and the kernel rejects the app's 404`, async t => {
      const { prove, wire } = await harness(t)
      const out = await prove(segment)
      assert.ok(wire.includes(`GET /api/notes/${segment}`), wire.join('\n'))
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
    })
  }

  it('control: the same script with the created id leaves open the unchecked read', async t => {
    const { prove, wire } = await harness(t)
    const out = await prove('created.id')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(!wire.some(line => line.endsWith('/undefined')))
  })
})
