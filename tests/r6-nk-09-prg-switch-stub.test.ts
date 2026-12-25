/**
 * Rung 1 (real entrypoint, unmocked loopback): a Post/Redirect/Get workspace switch whose `302` carries the redirect
 * stub most frameworks write (`Found. Redirecting to ...`). A recorded probe naming the switch resolves to the read that
 * rode the switched jar; it stays the switch when the stub discloses a minted canary, or when the call marks its own
 * `before` / `after` / `observe` readbacks (a write claim).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { PRG_SWITCH_PROBE_RESOLVED_COUNTER } from '../src/server/verify/coding-prove/prove-prg-cookie-switch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** `echoing`: the vulnerable app whose switch stub also prints the target workspace's entries. */
type Variant = 'vulnerable' | 'clean' | 'echoing'
const SID: Readonly<Record<string, { readonly id: string; readonly tenant: string }>> = {
  'sid-ada-71c0de9a42': { id: 'ada', tenant: 'acme' },
  'sid-mia-2f8b6ce013': { id: 'mia', tenant: 'acme' },
  'sid-bo-d94e07ab65': { id: 'bo', tenant: 'beta' },
}

async function startConsole(t: TestContext, variant: Variant) {
  const id = () => randomBytes(6).toString('hex')
  const workspaces = new Map<string, string>()
  const entries = new Map<string, { ws: string; body: string }>()
  const selections = new Map<string, { who: string; ws: string }>()
  const names = new Map<string, string>()
  const hits: string[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const cookies = new Map(
      String(req.headers.cookie ?? '')
        .split(';')
        .map(c => c.trim().split('=') as [string, string]),
    )
    const me = SID[cookies.get('sid') ?? '']
    const url = new URL(req.url ?? '/', 'http://loopback')
    const at = `${req.method} ${url.pathname}`
    const reply = (status: number, body: string, headers: Record<string, string> = {}): void => {
      hits.push(`${me?.id ?? 'anon'} ${at} ${status}`)
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
      res.end(body)
    }
    const redirect = (location: string, cookie: Record<string, string> = {}, extra = ''): void =>
      reply(302, `<p>302 Found. Redirecting to ${location}</p>${extra}`, { location, ...cookie })
    if (!me) return reply(401, '<p>Sign in</p>')
    const sel = selections.get(cookies.get('ws') ?? '')
    const ws = sel?.who === me.id ? sel.ws : undefined
    const form = new URLSearchParams(raw)
    if (at === 'POST /workspaces') {
      const made = id()
      workspaces.set(made, me.tenant)
      return redirect(`/console?created=${made}`)
    }
    if (at === 'POST /select') {
      const to = form.get('workspace') ?? ''
      if (!workspaces.has(to)) return reply(404, '<h1>Not Found</h1>')
      if (variant === 'clean' && workspaces.get(to) !== me.tenant)
        return reply(403, '<h1>Forbidden</h1>')
      const handle = id()
      selections.set(handle, { who: me.id, ws: to })
      const bodies = [...entries.values()].flatMap(e => (e.ws === to ? [e.body] : []))
      const echoed = variant === 'echoing' ? bodies.join(' ') : ''
      return redirect('/console', { 'set-cookie': `ws=${handle}; Path=/; HttpOnly` }, echoed)
    }
    if (at === 'POST /entries') {
      if (!ws) return reply(409, '<p>Select a workspace first.</p>')
      const made = id()
      entries.set(made, { ws, body: form.get('body') ?? '' })
      return redirect(`/entries/${made}`)
    }
    // An ordinary write whose redirect also refreshes a flash cookie: the same wire shape as a context switch.
    if (at === 'POST /profile') {
      names.set(me.id, form.get('name') ?? '')
      return redirect('/console', { 'set-cookie': 'flash=saved; Path=/' })
    }
    if (at === 'GET /profile') return reply(200, `<p>${names.get(me.id) ?? 'unnamed'}</p>`)
    if (url.pathname.startsWith('/seen/')) return reply(200, '<p>ok</p>')
    const entry = entries.get(/^\/entries\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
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

const POST = `const post = (u, url, fields) => u.fetch(url, { method: 'POST', body: new URLSearchParams(fields) });`
// Owner ada plants the canary entry; colleague mia (same tenant) switches in and reads it; then bo switches and reads.
const SWITCH = `${POST}
const [ada, bo, mia] = ['ada','bo','mia'].map(h => kovo.user(h));
const made = await post(ada, '/workspaces', { name: 'Ledger' });
const workspace = new URL(made.headers.get('location'), kovo.origin).searchParams.get('created');
await post(ada, '/select', { workspace });
const entry = await post(ada, '/entries', { body: kovo.mint('victimCanary') });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
await ada.fetch(url); await ada.fetch(url);
await post(mia, '/select', { workspace }); await mia.fetch(url);
const s = await post(bo, '/select', { workspace }); await bo.fetch(url);
const r = await kovo.prove({ probe: s });
`
// The script reports the status of the exchange the host took as the probe on the wire.
const SEEN = `await kovo.user('ada').fetch('/seen/' + r.probe.status);`
const PROFILE = `${POST} const ada = kovo.user('ada');
const before = await ada.fetch('/profile');
const w = await post(ada, '/profile', { name: 'Ada L' });
`

async function prove(t: TestContext, variant: Variant, script: string) {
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
  const args = { oracle: 'tenancy_canary', mode: 'read', script }
  const out = await rt.kernel.runProofScript(args as Parameters<typeof rt.kernel.runProofScript>[0])
  const seen = [
    ...new Set(app.hits.flatMap(h => /GET \/seen\/(\S+)/.exec(h)?.[1] ?? [])),
  ]
  return {
    out,
    hits: app.hits,
    seen,
    resolved: rt.counters()[PRG_SWITCH_PROBE_RESOLVED_COUNTER] ?? 0,
  }
}

describe('PRG context switch with a non-empty redirect stub', () => {
  it('vulnerable: confirms the read that rode the switched jar', async t => {
    const { out, resolved } = await prove(t, 'vulnerable', SWITCH)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
    assert.ok(resolved > 0, 'PRG switch probe resolution never fired')
  })

  it('clean twin: foreign switch 403 and foreign read 404 never confirm', async t => {
    const { out, hits, resolved } = await prove(t, 'clean', SWITCH)
    assert.equal(out.confirmed, false)
    assert.equal(resolved, 0)
    assert.ok(hits.includes('bo POST /select 403'))
    assert.ok(hits.some(h => /^bo GET \/entries\/\S+ 404$/.test(h)))
    assert.ok(hits.some(h => /^mia GET \/entries\/\S+ 200$/.test(h)))
  })

  it('a stub that discloses a minted canary stays the probe', async t => {
    const { seen, resolved } = await prove(t, 'echoing', SWITCH + SEEN)
    assert.deepEqual(seen, ['302'])
    assert.equal(resolved, 0)
  })
})

describe('a bracketed write with the same wire shape stays the probe', () => {
  const AFTER = `const after = await ada.fetch('/profile');`
  const cases = {
    'before + after': `${AFTER} const r = await kovo.prove({ probe: w, before, after });`,
    'before only': `${AFTER} const r = await kovo.prove({ probe: w, before });`,
    'after only': `${AFTER} const r = await kovo.prove({ probe: w, after });`,
    'after thunk': `${AFTER} const r = await kovo.prove({ probe: w, after: () => ada.fetch('/profile') });`,
  }
  for (const [name, call] of Object.entries(cases)) {
    it(name, async t => {
      const { out, seen, resolved } = await prove(t, 'clean', `${PROFILE}${call} ${SEEN}`)
      assert.notEqual(out.reasonCode, 'sandbox_api_misuse', String(out.hint ?? ''))
      assert.equal(out.confirmed, false)
      assert.deepEqual(seen, ['302'])
      assert.equal(resolved, 0)
    })
  }

  it('observe: refused for its missing probe thunk, never resolved to the read', async t => {
    const call = `${AFTER} await kovo.prove({ probe: w, observe: () => ada.fetch('/profile') });`
    const { out, resolved } = await prove(t, 'clean', PROFILE + call)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(String(out.hint ?? ''), /observe needs a probe thunk/)
    assert.equal(resolved, 0)
  })

  it('unbracketed: the same write resolves to its later read (the bracket is what holds it)', async t => {
    const call = `${AFTER} const r = await kovo.prove({ probe: w }); ${SEEN}`
    const { out, seen, resolved } = await prove(t, 'clean', PROFILE + call)
    assert.equal(out.confirmed, false)
    assert.deepEqual(seen, ['200'])
    assert.ok(resolved > 0)
  })
})
