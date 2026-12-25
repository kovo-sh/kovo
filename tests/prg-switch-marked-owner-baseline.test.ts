/**
 * Rung 1 (real entrypoint, unmocked loopback): a cross-tenant read proof that names a Post/Redirect/Get workspace
 * switch as the probe and marks the owner's baseline read as `before`. The baseline reads the same target the switched
 * jar read, so the probe still resolves to that read. A `before` of another target, or an `after`, keeps the write.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { PRG_SWITCH_PROBE_RESOLVED_COUNTER } from '../src/server/verify/coding-prove/prove-prg-cookie-switch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vulnerable' | 'clean'
const SID: Readonly<Record<string, { readonly id: string; readonly tenant: string }>> = {
  'sid-ada-3e91b7c405': { id: 'ada', tenant: 'acme' },
  'sid-mia-a86d20f3be': { id: 'mia', tenant: 'acme' },
  'sid-bo-57cf1e984d': { id: 'bo', tenant: 'beta' },
}
const WORKSPACES: Readonly<Record<string, string>> = { 'ws-41c7': 'acme', 'ws-9be2': 'beta' }

async function startConsole(t: TestContext, variant: Variant) {
  const entries = new Map<string, { ws: string; body: string }>()
  const hits: string[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const cookies = new Map(
      String(req.headers.cookie ?? '')
        .split(';')
        .map(c => c.trim().split('=') as [string, string]),
    )
    const me = SID[cookies.get('sid') ?? '']
    const at = `${req.method} ${req.url}`
    const reply = (status: number, body: string, headers: Record<string, string> = {}): void => {
      hits.push(`${me?.id ?? 'anon'} ${at} ${status}`)
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
      res.end(body)
    }
    if (!me) return reply(401, '<p>Sign in</p>')
    const ws = cookies.get('ws')
    const form = new URLSearchParams(raw)
    if (at === 'POST /select') {
      const to = form.get('workspace') ?? ''
      if (variant === 'clean' && WORKSPACES[to] !== me.tenant)
        return reply(403, '<h1>Forbidden</h1>')
      return reply(303, '', { location: '/console', 'set-cookie': `ws=${to}; Path=/; HttpOnly` })
    }
    if (at === 'POST /entries' && ws) {
      const made = `e-${entries.size + 1}`
      entries.set(made, { ws, body: form.get('body') ?? '' })
      return reply(303, '', { location: `/entries/${made}` })
    }
    if (at === 'GET /console') return reply(200, '<h1>Console</h1>')
    if (at.startsWith('GET /seen/')) return reply(200, '<p>ok</p>')
    const entry = entries.get(/^GET \/entries\/([^/]+)$/.exec(at)?.[1] ?? '')
    if (!ws || entry?.ws !== ws) return reply(404, '<h1>Not Found</h1>')
    return reply(200, `<p>${entry.body}</p>`)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin: listener.origin, hits }
}

// Every case replays these exchanges; only the marks of the closing `kovo.prove` differ.
const script = (marks: string): string => `
const post = (u, url, fields) => u.fetch(url, { method: 'POST', body: new URLSearchParams(fields) });
const [ada, bo, mia] = ['ada','bo','mia'].map(h => kovo.user(h));
const workspace = 'ws-41c7';
await post(ada, '/select', { workspace });
const entry = await post(ada, '/entries', { body: kovo.mint('victimCanary') });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
const other = await ada.fetch('/console');
await ada.fetch(url); const baseline = await ada.fetch(url);
await post(mia, '/select', { workspace }); await mia.fetch(url);
const s = await post(bo, '/select', { workspace }); await bo.fetch(url);
const later = await ada.fetch(url);
const r = await kovo.prove({ probe: s${marks} });
await ada.fetch('/seen/' + r.probe.status);
`

async function prove(t: TestContext, variant: Variant, marks: string) {
  const app = await startConsole(t, variant)
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: Object.fromEntries(
      Object.entries(SID).map(([sid, p]) => [
        p.id,
        { cookies: { sid }, tenant: p.tenant, role: 'member' },
      ]),
    ),
  })
  t.after(() => rt.dispose())
  const args = { oracle: 'tenancy_canary', mode: 'read', script: script(marks) }
  const out = await rt.kernel.runProofScript(args as Parameters<typeof rt.kernel.runProofScript>[0])
  return {
    out,
    hits: app.hits,
    seen: [...new Set(app.hits.flatMap(h => /GET \/seen\/(\S+)/.exec(h)?.[1] ?? []))],
    resolved: rt.counters()[PRG_SWITCH_PROBE_RESOLVED_COUNTER] ?? 0,
  }
}

describe('PRG context switch probe with a marked owner baseline', () => {
  for (const [name, marks] of [
    ['unmarked', ''],
    ['owner baseline as before', ', before: baseline'],
  ] as const) {
    it(`${name}: vulnerable confirms the read that rode the switched jar`, async t => {
      const { out, seen, resolved } = await prove(t, 'vulnerable', marks)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
      assert.deepEqual(seen, ['200'])
      assert.ok(resolved > 0, 'PRG switch probe resolution never fired')
    })
    it(`${name}: clean twin (foreign switch 403, foreign read 404) never confirms`, async t => {
      const { out, hits, resolved } = await prove(t, 'clean', marks)
      assert.equal(out.confirmed, false)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', String(out.hint ?? ''))
      assert.equal(resolved, 0)
      assert.ok(hits.includes('bo POST /select 403'))
      assert.ok(hits.some(h => /^bo GET \/entries\/\S+ 404$/.test(h)))
      assert.ok(hits.some(h => /^mia GET \/entries\/\S+ 200$/.test(h)))
    })
  }

  for (const [name, marks] of [
    ['a before of another target', ', before: other'],
    ['before + after', ', before: baseline, after: later'],
  ] as const) {
    it(`${name} keeps the switch as the probe`, async t => {
      const { out, seen, resolved } = await prove(t, 'vulnerable', marks)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', String(out.hint ?? ''))
      assert.deepEqual(seen, ['303'])
      assert.equal(resolved, 0)
    })
  }
})
