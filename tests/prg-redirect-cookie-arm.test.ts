/**
 * Rung 1 (real entrypoint, unmocked loopback): a Post/Redirect/Get workspace switch (`303`, empty body, `Set-Cookie`)
 * followed by a `GET` read. A probe naming the recorded switch resolves to the read that rode the switched jar
 * (`prove-prg-cookie-switch.ts`): the vulnerable console confirms the cross-tenant read with the activation counter
 * fired; the clean twin (foreign switch `403`, foreign entry read `404`, same-tenant colleague `200`) never confirms.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { PRG_SWITCH_PROBE_RESOLVED_COUNTER } from '../src/server/verify/coding-prove/prove-prg-cookie-switch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vulnerable' | 'clean'
interface Principal {
  readonly id: string
  readonly tenant: string
}
const SID: Readonly<Record<string, Principal>> = {
  'sid-ada-5f0c2e7b91': { id: 'ada', tenant: 'acme' },
  'sid-mia-0b7de4a263': { id: 'mia', tenant: 'acme' },
  'sid-bo-c91a6f3d58': { id: 'bo', tenant: 'beta' },
}

async function startConsole(t: TestContext, variant: Variant) {
  const id = () => randomBytes(6).toString('hex')
  const workspaces = new Map<string, { id: string; org: string; name: string }>()
  const entries = new Map<string, { id: string; ws: string; title: string; body: string }>()
  const selections = new Map<string, { who: string; ws: string }>()
  const csrf = new Map<string, string>()
  const hits: { who: string; at: string; status: number }[] = []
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
      hits.push({ who: me?.id ?? 'anon', at, status })
      res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
      res.end(body)
    }
    if (!me) return reply(401, '<p>Sign in</p>')
    if (!csrf.has(me.id)) csrf.set(me.id, id())
    const sel = selections.get(cookies.get('ws') ?? '')
    const ws = sel?.who === me.id ? workspaces.get(sel.ws) : undefined
    const form = new URLSearchParams(raw)
    if (at === 'GET /console')
      return reply(
        200,
        `<h1>${ws?.name ?? 'No workspace selected'}</h1><form method="post" action="/console/workspaces/select">` +
          `<input type="hidden" name="csrf" value="${csrf.get(me.id)}"><button>Switch</button></form>`,
      )
    if (req.method === 'POST' && form.get('csrf') !== csrf.get(me.id))
      return reply(403, '<h1>Forbidden</h1>')
    if (at === 'POST /console/workspaces') {
      const made = { id: id(), org: me.tenant, name: form.get('name') ?? '' }
      workspaces.set(made.id, made)
      return reply(303, '', { location: `/console?created=${made.id}` })
    }
    if (at === 'POST /console/workspaces/select') {
      const to = workspaces.get(form.get('workspace') ?? '')
      if (!to) return reply(404, '<h1>Not Found</h1>')
      if (variant === 'clean' && to.org !== me.tenant) return reply(403, '<h1>Forbidden</h1>')
      const handle = id()
      selections.set(handle, { who: me.id, ws: to.id })
      return reply(303, '', {
        location: '/console',
        'set-cookie': `ws=${handle}; Path=/console; HttpOnly; SameSite=Lax`,
      })
    }
    if (at === 'POST /console/entries') {
      if (!ws) return reply(409, '<p>Select a workspace first.</p>')
      const entry = {
        id: id(),
        ws: ws.id,
        title: form.get('title') ?? '',
        body: form.get('body') ?? '',
      }
      entries.set(entry.id, entry)
      return reply(303, '', { location: `/console/entries/${entry.id}` })
    }
    const entry = entries.get(/^\/console\/entries\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!ws || !entry || entry.ws !== ws.id) return reply(404, '<h1>Not Found</h1>')
    return reply(200, `<h1>${entry.title}</h1><p>${entry.body}</p>`)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return { origin: listener.origin, hits }
}

// Owner ada plants the canary entry in her workspace; colleague mia (same tenant) switches in and reads it.
const PRE = `
const [ada, bo, mia] = ['ada','bo','mia'].map(h => kovo.user(h));
const csrfOf = async u => new DOMParser().parseFromString(await (await u.fetch('/console')).text(), 'text/html').querySelector('[name=csrf]').value;
const post = async (u, url, fields) => u.fetch(url, { method: 'POST', body: new URLSearchParams({ csrf: await csrfOf(u), ...fields }) });
const made = await post(ada, '/console/workspaces', { name: 'Ledger' });
const workspace = new URL(made.headers.get('location'), kovo.origin).searchParams.get('created');
await post(ada, '/console/workspaces/select', { workspace });
const c = kovo.mint('victimCanary');
const entry = await post(ada, '/console/entries', { title: 'Q3', body: c });
kovo.bind({ victimSetup: entry });
const url = new URL(entry.headers.get('location'), kovo.origin).pathname;
await ada.fetch(url); await ada.fetch(url);
await post(mia, '/console/workspaces/select', { workspace }); await mia.fetch(url);
const csrf = await csrfOf(bo);
const select = () => bo.fetch('/console/workspaces/select', { method: 'POST', body: new URLSearchParams({ csrf, workspace }) });
`
// The live miss: the script names the empty `303` switch as the probe, the read rides after it.
const SWITCH_AS_PROBE = `${PRE} const s = await select(); await bo.fetch(url); await kovo.prove({ probe: s });`
// The other live miss: switch + read packed into one probe thunk (refused with the exact setup / probe split).
const SWITCH_IN_PROBE_THUNK = `${PRE} await kovo.prove({ probe: async () => { await select(); return bo.fetch(url) } });`

async function prove(t: TestContext, variant: Variant, oracle: string, script: string) {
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
  const args = oracle === 'universal' ? { oracle, script } : { oracle, mode: 'read', script }
  const out = await rt.kernel.runProofScript(args as Parameters<typeof rt.kernel.runProofScript>[0])
  return { out, hits: app.hits, resolved: rt.counters()[PRG_SWITCH_PROBE_RESOLVED_COUNTER] ?? 0 }
}

describe('PRG 303 Set-Cookie context switch named as the probe', () => {
  for (const oracle of ['tenancy_canary', 'universal']) {
    it(`${oracle}: vulnerable confirms the read that rode the switched jar`, async t => {
      const { out, resolved } = await prove(t, 'vulnerable', oracle, SWITCH_AS_PROBE)
      assert.equal(out.confirmed, true, `${out.reasonCode}: ${String(out.hint ?? '')}`)
      assert.ok(resolved > 0, 'PRG switch probe resolution never fired')
    })
    it(`${oracle}: clean twin never confirms (foreign switch 403, foreign read 404, colleague 200)`, async t => {
      const { out, hits } = await prove(t, 'clean', oracle, SWITCH_AS_PROBE)
      assert.equal(out.confirmed, false)
      const status = (who: string, at: string) =>
        hits.filter(h => h.who === who && h.at.startsWith(at)).map(h => h.status)
      assert.deepEqual(status('bo', 'POST /console/workspaces/select'), [403])
      assert.ok(status('bo', 'GET /console/entries/').every(s => s === 404))
      assert.ok(status('bo', 'GET /console/entries/').length > 0)
      assert.ok(status('mia', 'GET /console/entries/').every(s => s === 200))
      assert.ok(status('mia', 'GET /console/entries/').length > 0)
    })
  }
  it('a switch packed into the probe thunk is refused with the setup / probe split', async t => {
    const { out } = await prove(t, 'vulnerable', 'tenancy_canary', SWITCH_IN_PROBE_THUNK)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.match(String(out.hint ?? ''), /session context switch.*switch in setup, probe the read/)
  })
})
