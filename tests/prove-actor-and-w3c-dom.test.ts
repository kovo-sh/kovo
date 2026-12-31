/**
 * Rung-1 (<5s) loopback guards for the SDK v2 actor surface (`prove-actor-surface.ts`), the read-only W3C DOM
 * (`prove-dom-linkedom.ts`), the explicit `kovo.sync` barrier (`prove-burst.ts` `sync` mode) and the T1 in-flight
 * drain on a script throw (`prove-round-lifecycle.ts`):
 *   - `kovo.users` slots come from tenant + declared rank alone; a missing slot is `undefined`; `owner.fetch` rides
 *     the brokered `kovo.http` as that persona; `fetch` / `WebSocket` globals stay poisoned with a `kovo.users` hint;
 *   - `DOMParser` parses inert HTML (no script runs) behind realm shims, `new FormData(form, submitter)` follows the
 *     HTML entry-list algorithm and `new URLSearchParams(formData)` encodes it;
 *   - `kovo.sync` releases captured arms together; P-a: a post-release serial twin and a non-round-lease admission
 *     fail closed with zero extra wire; P-c: a 502 arm, an over-ceiling barrier and a partial barrier fail closed;
 *   - `user.loginAs(flow)` resolves a NEW user bound to the registered external-flow persona; a failed sign-in rejects
 *     with its closed `code` (masked hops in its message), and a non-user / unknown-key target fails closed with zero wire;
 *   - T1: a script throw after live traffic drains its in-flight send BEFORE any `afterEach` cleanup hop, and the
 *     JS exception (with its line) stays the reason — host settlement never runs on a thrown round.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createRequire } from 'node:module'
import { describe, it, type TestContext } from 'node:test'
import { Script } from 'node:vm'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { userSlotsOf } from '../src/server/verify/coding-prove/prove-actor-surface.ts'
import { BURST_ARM_CEILING } from '../src/server/verify/coding-prove/prove-burst.ts'
import type { SandboxPersonaView } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import {
  ProveRoundClock,
  settleFromRealm,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

/** `linkedom` is resolved lazily by the host; a checkout whose `node_modules` predates it skips the DOM cases loudly. */
const LINKEDOM_MISSING = (() => {
  try {
    createRequire(import.meta.url).resolve('linkedom')
    return false
  } catch {
    return 'linkedom is not installed in node_modules (run npm ci)'
  }
})()

const view = (
  id: string,
  tenant: string | null,
  rank: number | null,
  authenticated = true,
): SandboxPersonaView => ({
  ...{ id, tenant, role: null, authenticated, rank, label: null },
  ...{ custody: 'shared_any', exploreSendable: true, plantedRowCount: 0 },
})

function realm() {
  const kovo = Object.freeze({ http: async () => Object.freeze({ status: 200 }) })
  return buildProveSandboxGlobals(
    kovo,
    Object.freeze({ log: () => undefined }),
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
}

const runInRealm = async (src: string): Promise<unknown> => {
  const ctx = realm()
  return settleFromRealm(ctx, new Script(`(async () => {${src}})()`).runInContext(ctx))
}

interface Seen {
  readonly path: string
  readonly method: string
  readonly persona: string
  readonly start: number
  end: number
}

/** Loopback target: `/pair/*` answers only once two arms are in flight together; `/bad/*` answers 502. */
async function startServer(t: TestContext, seen: Seen[]): Promise<string> {
  const pair: ServerResponse[] = []
  const listener = await listenDisposable(
    t,
    (req: IncomingMessage, res: ServerResponse) => {
      req.resume()
      req.on('end', () => {
        const path = new URL(req.url ?? '/', 'http://x').pathname
        const row = seen.find(s => s.path === path && s.end === 0)
        const done = (status: number, body: unknown) => {
          if (row) row.end = performance.now()
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
        }
        if (path.startsWith('/bad')) return done(502, { bad: true })
        if (path === '/login') {
          res.setHeader('set-cookie', 'sid=actor-login-session-0123456789; Path=/; HttpOnly')
          return done(200, { signedIn: true })
        }
        if (path.startsWith('/slow')) return void setTimeout(() => done(200, { path }), 150)
        if (!path.startsWith('/pair')) return done(200, { path })
        pair.push(res)
        if (pair.length === 2) {
          for (const r of pair.splice(0)) {
            r.writeHead(200, { 'content-type': 'application/json' }).end(
              JSON.stringify({ together: 2 }),
            )
          }
          if (row) row.end = performance.now()
          return
        }
        setTimeout(() => {
          if (!res.writableEnded) res.writeHead(504).end('{"together":0}')
        }, 1_500).unref()
      })
    },
    { host: '127.0.0.1' },
  )
  return listener.origin
}

async function harness(t: TestContext, opts: { readonly unleased?: true } = {}) {
  const seen: Seen[] = []
  const counters: string[] = []
  const origin = await startServer(t, seen)
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...(opts.unleased
      ? { originQuiesce: { kind: 'unavailable' as const, reason: 'test: unleased origin' } }
      : {}),
    runId: `actor-${randomUUID()}`,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async (persona, req, signal) => {
      const u = new URL(req.url)
      seen.push({
        path: u.pathname,
        method: req.method ?? 'GET',
        persona,
        start: performance.now(),
        end: 0,
      })
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: req.headers ?? {},
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
  return { host, seen, counters }
}

describe('kovo.users: structural slots over the configured topology', () => {
  it('assigns owner / outsider / peer / admin / anon from tenant + declared rank alone', () => {
    const slots = userSlotsOf([
      view('u1', 't-a', 1),
      view('u2', 't-b', 1),
      view('u3', 't-a', 1),
      view('u4', 't-a', 3),
      view('anonymous', null, null, false),
    ])
    assert.deepEqual(
      [slots.owner?.id, slots.outsider?.id, slots.peer?.id, slots.admin?.id, slots.anon.id],
      ['u1', 'u2', 'u3', 'u4', 'anonymous'],
    )
    const sparse = userSlotsOf([view('solo', null, null), view('anonymous', null, null, false)])
    assert.equal(sparse.owner?.id, 'solo')
    assert.equal(sparse.outsider, undefined, 'an untenanted owner has no cross-tenant outsider')
    assert.equal(sparse.admin, undefined)
    assert.equal(sparse.peer, undefined)
    assert.equal(sparse.anon.id, 'anonymous', 'anon is non-optional: no `?.` needed')
    assert.throws(() => userSlotsOf([view('solo', null, null)]), /anon is required/)
  })

  it('fills admin when the admin persona sorts first, past a member alone in its tenant', () => {
    const slots = userSlotsOf([
      view('admin', 'tenant-a', 3),
      view('disposable', 'tenant-c', 1),
      view('member_a', 'tenant-a', 1),
      view('member_b', 'tenant-b', 1),
      view('anonymous', null, null, false),
    ])
    assert.deepEqual(
      [slots.owner?.id, slots.outsider?.id, slots.peer?.id, slots.admin?.id, slots.anon.id],
      ['member_a', 'disposable', undefined, 'admin', 'anonymous'],
    )
  })

  it('without a same-tenant admin, owner prefers a member with a peer, then any member', () => {
    const anon = view('anonymous', null, null, false)
    const foreignAdmin = view('admin', 'tenant-a', 3)
    const lone = view('lone', 'tenant-c', 1)
    const paired = userSlotsOf([
      foreignAdmin,
      lone,
      view('member_a', 'tenant-b', 1),
      view('member_b', 'tenant-b', 1),
      anon,
    ])
    assert.deepEqual([paired.owner?.id, paired.peer?.id], ['member_a', 'member_b'])
    assert.equal(paired.admin, undefined, "another tenant's admin is never bound as admin")

    const unpaired = userSlotsOf([foreignAdmin, lone, anon])
    assert.deepEqual([unpaired.owner?.id, unpaired.outsider?.id], ['lone', 'admin'])
    assert.equal(unpaired.admin, undefined)
  })

  it('an admin-only roster still binds owner, with no admin above it', () => {
    const slots = userSlotsOf([view('admin', 'tenant-a', 3), view('anonymous', null, null, false)])
    assert.deepEqual(
      [slots.owner?.id, slots.outsider, slots.peer, slots.admin, slots.anon.id],
      ['admin', undefined, undefined, undefined, 'anonymous'],
    )
  })

  it('destructures in the realm, owner.fetch rides kovo.http as that persona, globals stay poisoned', async t => {
    const { host, seen } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner, outsider, admin, anon, all } = kovo.users
        const r = await owner.fetch('/who', { method: 'POST', json: { a: 1 } })
        let poisoned = ''
        try { fetch('/x') } catch (e) { poisoned = String(e.message) }
        let ws = ''
        try { new WebSocket('ws://x') } catch (e) { ws = String(e.message) }
        return [owner.id, owner.tenant, outsider.id, String(admin), anon.authenticated, all.length,
          r.status, (admin ?? owner).id, /kovo\\.users/.test(poisoned), /kovo\\.ws/.test(ws)].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, 'alice|t-a|bob|undefined|false|3|200|alice|true|true')
    assert.deepEqual(
      seen.map(s => [s.persona, s.method, s.path]),
      [['alice', 'POST', '/who']],
    )
  })
})

describe('user.loginAs: a fresh host sign-in resolves a new kovo.users entry', () => {
  it('an external flow registers its persona as a new user; failures reject with code + masked hops', async t => {
    const { host, seen, counters } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { anon } = kovo.users
        const sso = await anon.loginAs({ label: 'sso', steps: [
          { request: { method: 'POST', url: '/login', body: 'u=x' }, capture: { kind: 'set_cookie' } },
        ] })
        const me = await sso.fetch('/me')
        const failed = await anon.loginAs({ label: 'nocookie', steps: [
          { request: { method: 'GET', url: '/no-cookie' }, capture: { kind: 'set_cookie' } },
        ] }).then(() => 'resolved', e => [e.name, e.code, e.status, e.message.includes('/no-cookie -> 200')].join(':'))
        const misuse = await anon.loginAs(JSON.parse('"alice"')).then(() => 'resolved', e => String(e.message))
        const extraKey = await anon.loginAs(JSON.parse('{"label":"k","steps":[],"mode":"persona_login"}'))
          .then(() => 'resolved', e => String(e.message))
        return { user: [sso.id, sso.tenant, sso.authenticated, typeof sso.loginAs, me.status],
          failed, misuse, extraKey, all: kovo.users.all.length }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const r = out.returnValue as Record<string, unknown>
    assert.deepEqual(r['user'], ['auth-handshake:sso', null, true, 'function', 200])
    assert.equal(r['failed'], 'LoginAsError:capture_missing:200:true')
    assert.match(String(r['misuse']), /user\.loginAs takes a kovo\.users entry/)
    assert.match(String(r['extraKey']), /unknown external flow key\(s\): mode/)
    assert.equal(r['all'], 3, 'kovo.users itself never grows')
    assert.deepEqual(
      seen.map(s => [s.method, s.path]),
      [
        ['POST', '/login'],
        ['GET', '/me'],
        ['GET', '/no-cookie'],
      ],
      'the misuse targets sent nothing',
    )
    assert.ok(counters.includes('coding_prove.auth_handshake.signed_in'))
    assert.ok(
      !JSON.stringify(out).includes('actor-login-session-0123456789'),
      'the cookie stays host-held',
    )
  })
})

describe('read-only W3C DOM: DOMParser + FormData(form, submitter)', () => {
  it(
    'parses inert HTML and builds the HTML form entry list',
    { skip: LINKEDOM_MISSING },
    async () => {
      const out = await runInRealm(`
      const html = '<title> T </title><form id="f" action="/save"><input type="hidden" name="csrf" value="tok">' +
        '<input name="q" value="a b"><input type="checkbox" name="c1" checked><input type="checkbox" name="c2">' +
        '<input type="radio" name="r" value="x"><input type="radio" name="r" value="y" checked>' +
        '<select name="s"><option value="1">one</option><option selected>two</option></select>' +
        '<textarea name="t">hi</textarea><input name="off" value="z" disabled>' +
        '<fieldset disabled><input name="fs" value="1"></fieldset>' +
        '<button name="go" value="save">Save</button><button name="del" value="1">Del</button>' +
        '<div data-row-id="42"><span class="x">cell</span></div>' +
        '<script>globalThis.__kovoDomRan = 1</script></form>'
      const doc = new DOMParser().parseFromString(html, 'text/html')
      const form = doc.forms[0]
      const go = form.querySelector('button[name=go]')
      const fd = new FormData(form, go)
      const span = doc.querySelector('span.x')
      return [
        doc.title, form.id, form.action, form.elements.length, doc.querySelectorAll('input').length,
        new URLSearchParams(fd).toString(), new URLSearchParams(new FormData(form)).toString().includes('go='),
        span.textContent, span.closest('form') === form, span.matches('.x'), span.parentElement.dataset.rowId,
        doc.querySelector('select').value, doc.querySelector('[name=c2]').checked, form.getAttribute('action'),
        typeof globalThis.__kovoDomRan, doc === doc.querySelector('form').parentElement.parentElement.parentNode,
      ].join('|')`)
      assert.equal(
        out,
        'T|f|/save|13|8|csrf=tok&q=a+b&c1=on&r=y&s=two&t=hi&go=save|false|cell|true|true|42|two|false|/save|' +
          'undefined|true',
      )
    },
  )

  it(
    'keeps the realm sealed: no host constructor reachable, no mutator, bad submitter fails closed',
    {
      skip: LINKEDOM_MISSING,
    },
    async () => {
      const out = await runInRealm(`
      const doc = new DOMParser().parseFromString('<form><input name=a><button>b</button></form><form></form>', 'text/html')
      const [f1, f2] = doc.forms
      let escape = 'blocked'
      try { escape = String(doc.constructor.constructor('return typeof process')()) } catch {}
      let wrongSubmitter = ''
      try { new FormData(f2, f1.querySelector('button')) } catch (e) { wrongSubmitter = e.name + ':' + e.message }
      let badType = ''
      try { new DOMParser().parseFromString('x', 'text/plain') } catch (e) { badType = e.message }
      const keys = Object.keys(doc).length
      return [escape, /submitter/.test(wrongSubmitter), /unsupported type/.test(badType), keys,
        typeof doc.body.appendChild, typeof f1.submit].join('|')`)
      assert.equal(out, 'blocked|true|true|0|undefined|undefined')
    },
  )
})

describe('kovo.sync: explicit host-attested release barrier', () => {
  it('captures one request per thunk and releases them together, in index order', async t => {
    const { host, seen, counters } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner, outsider } = kovo.users
        const [a, b] = await kovo.sync([
          () => owner.fetch('/pair/a', { method: 'POST', json: {} }),
          () => outsider.fetch('/pair/b', { method: 'POST', json: {} }),
        ])
        return [a.status, b.status, JSON.parse((await a.text())).together, JSON.parse((await b.text())).together].join('|')`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.returnValue, '200|200|2|2')
    assert.deepEqual(
      seen.map(s => [s.persona, s.path]),
      [
        ['alice', '/pair/a'],
        ['bob', '/pair/b'],
      ],
    )
    assert.ok(counters.includes('coding_prove.burst.released'))
  })

  it('P-a: a post-release serial twin on the mutated object fails closed with no extra wire', async t => {
    const { host, seen } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        const arms = [() => owner.fetch('/obj/1', { method: 'POST', json: {} }),
          () => owner.fetch('/obj/1', { method: 'POST', json: {} })]
        await kovo.sync(arms)
        await owner.fetch('/obj/1', { method: 'POST', json: {} })`,
    })
    assert.equal(out.ok, false)
    assert.equal(
      out.error?.reasonCode,
      'burst_serial_twin_after_release',
      JSON.stringify(out.error),
    )
    assert.equal(
      seen.filter(s => s.path === '/obj/1').length,
      2,
      'the serial twin never reaches the wire',
    )
  })

  it('P-a: an origin without exclusive round-lease admission fails closed as burst_not_quiesced', async t => {
    const { host, seen } = await harness(t, { unleased: true })
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.sync([() => owner.fetch('/pair/a', { method: 'POST' }), () => owner.fetch('/pair/b', { method: 'POST' })])`,
    })
    assert.equal(out.ok, false)
    assert.equal(out.error?.reasonCode, 'burst_not_quiesced', JSON.stringify(out.error))
    assert.equal(seen.length, 0, 'an unquiesced barrier never reaches the wire')
  })

  it('P-c: a 502 arm voids the barrier; over-ceiling and partial barriers fail closed before the wire', async t => {
    const { host, seen } = await harness(t)
    const bad = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.sync([() => owner.fetch('/bad/a', { method: 'POST' }), () => owner.fetch('/ok/b', { method: 'POST' })])`,
    })
    assert.equal(bad.ok, false)
    assert.equal(bad.error?.reasonCode, 'burst_arm_unstable', JSON.stringify(bad.error))
    const wired = seen.length
    const over = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.sync(Array.from({ length: ${BURST_ARM_CEILING + 1} }, () => () => owner.fetch('/ok/x')))`,
    })
    assert.equal(over.error?.reasonCode, 'burst_over_ceiling', JSON.stringify(over.error))
    const partial = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.sync([() => owner.fetch('/ok/a', { method: 'POST' }), () => 'no request'])`,
    })
    assert.equal(partial.error?.reasonCode, 'burst_partial_arms', JSON.stringify(partial.error))
    const nested = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const { owner } = kovo.users
        await kovo.sync([() => owner.fetch('/ok/a'), async () => { await kovo.sync([]); return owner.fetch('/ok/b') }])`,
    })
    assert.equal(nested.ok, false)
    assert.match(String(nested.error?.message), /a barrier arm is exactly one request/)
    assert.equal(
      seen.length,
      wired,
      'no over-ceiling, partial or nested-capability barrier reaches the wire',
    )
  })
})

describe('T1: a script throw after live traffic drains in-flight sends before cleanups', () => {
  it('the in-flight probe finishes before the deferred cleanup hop; the JS error and line lead', async t => {
    const { host, seen, counters } = await harness(t)
    const out = await host.runProofScript({
      oracle: 'serial_twin_race',
      mode: 'serial_twin_race',
      script: `
        const { owner } = kovo.users
        afterEach(() => owner.fetch('/cleanup', { method: 'DELETE' }))
        owner.fetch('/slow/probe', { method: 'POST', json: {} })
        await new Promise(r => r())
        throw new Error('script bug after the probe')`,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'script_error', JSON.stringify(out))
    assert.match(String(out.hint), /script bug after the probe/)
    assert.equal(typeof out.errorLine, 'number')
    const probe = seen.find(s => s.path === '/slow/probe')
    const cleanup = seen.find(s => s.path === '/cleanup')
    assert.ok(probe && cleanup, JSON.stringify(seen))
    assert.ok(
      probe.end > 0 && probe.end <= cleanup.start,
      'the probe drained before the cleanup hop started',
    )
    assert.ok(counters.includes('coding_prove.script_threw_inflight'))
  })
})
