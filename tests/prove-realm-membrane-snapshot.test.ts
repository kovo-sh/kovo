/**
 * Realm membrane snapshot (`prove-realm-snapshot.ts`): `user.fetch` normalizes its arguments on the host queue, outside
 * the round's V8 watchdog, so script code reachable from an argument (getter, Proxy trap, own `toString` / `valueOf`,
 * a patched realm prototype behind a boxed primitive or a byte view) must run only inside the realm call frame, or
 * never. A script-supplied value that would need script code to read fails closed as `sandbox_api_misuse`; plain
 * strings / headers / JSON bodies / bytes snapshot into host-owned data unchanged.
 */
import { valueOf } from './helpers/result-arms.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'
import ts from 'typescript-v6'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { isRealmBinaryShim } from '../src/server/verify/coding-prove/prove-sandbox-binary.ts'
import { realmBodyCarrierOf } from '../src/server/verify/coding-prove/prove-form-carriers.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { prepareExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { normalizeBooleanOperandsMintOpts } from '../src/server/verify/coding-prove/prove-boolean-operands-opts.ts'
import {
  normalizeProveHttpCall,
  buildProveSandboxGlobals,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  NO_REALM_HANDLES,
  snapshotRealmInput,
} from '../src/server/verify/coding-prove/prove-realm-snapshot.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

interface Sent {
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
  readonly bodyBase64: string | undefined
}

function hostWith(sent: Sent[]) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'realm-snapshot',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([...PERSONAS]),
    send: async (_persona, req) => {
      sent.push({
        url: req.url,
        headers: { ...req.headers },
        body: req.body,
        bodyBase64: req.bodyBase64,
      })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
}

const notesOf = consoleNotesOf

async function runScript(script: string, timeoutMs = 2_000) {
  const sent: Sent[] = []
  const started = Date.now()
  const out = await hostWith(sent).runProofScript({ oracle: 'tenancy_canary', timeoutMs, script })
  return { out, sent, elapsedMs: Date.now() - started }
}

describe('prove realm membrane snapshot: script code runs only inside the watchdog', () => {
  it('a Proxy trap / getter is read exactly once, synchronously in the realm call frame', async () => {
    const { out, sent } = await runScript(`
      let traps = 0
      let gets = 0
      const headers = new Proxy({ 'x-a': '1' }, { get(t, k) { traps++; return t[k] } })
      const init = { get headers() { gets++; return headers } }
      const p = kovo.user('alice').fetch('/api/items', init)
      console.log('sync', traps + '/' + gets)
      await p
      console.log('after', traps + '/' + gets)
    `)
    assert.deepEqual(notesOf(out), { sync: '1/1', after: '1/1' })
    assert.equal(sent.length, 1)
    assert.equal(sent[0]!.headers['x-a'], '1')
  })

  it('an own toString / valueOf on a header value never runs; the call fails closed', async () => {
    const { out, sent } = await runScript(`
      let ran = 0
      const v = { toString() { ran++; return 'x' }, valueOf() { ran++; return 1 } }
      try { await kovo.user('alice').fetch('/api/items', { headers: { 'x-a': v } }) } catch (e) {
        console.log('code', e.reasonCode)
      }
      console.log('ran', String(ran))
    `)
    assert.deepEqual(notesOf(out), { code: 'sandbox_api_misuse', ran: '0' })
    assert.equal(sent.length, 0)
  })

  it('a non-terminating toString fails closed promptly instead of hanging the host', async () => {
    const { out, sent, elapsedMs } = await runScript(
      `await kovo.user('alice').fetch('/api/items', { headers: { 'x-a': { toString() { for (;;) {} } } } })`,
      500,
    )
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.ok(
      (out.hint ?? '').includes('args[2].headers.x-a.toString is a function'),
      String(out.hint),
    )
    assert.equal(sent.length, 0)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'spinning-header-tostring',
      ms: elapsedMs,
      budgetMs: 5_000,
    })
  })

  it('a non-terminating getter is bounded by the round watchdog (never on the host queue)', async () => {
    const { out, sent, elapsedMs } = await runScript(
      `await kovo.user('alice').fetch('/api/items', { get headers() { for (;;) {} } })`,
      80,
    )
    assert.equal(out.reasonCode, 'sandbox_timeout')
    assert.equal(sent.length, 0)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'spinning-header-getter',
      ms: elapsedMs,
      budgetMs: 5_000,
    })
  })

  it('a throwing getter surfaces to the script as its own catchable error', async () => {
    const { out, sent } = await runScript(`
      try { await kovo.user('alice').fetch('/api/items', { get headers() { throw new Error('boom') } }) } catch (e) {
        console.log('msg', e.message)
      }
    `)
    assert.deepEqual(notesOf(out), { msg: 'boom' })
    assert.equal(sent.length, 0)
  })

  it('patched realm prototypes behind boxed strings / byte views never run on the host', async () => {
    const { out, sent } = await runScript(`
      let ran = 0
      String.prototype.toString = function () { ran++; for (;;) {} }
      const TA = Object.getPrototypeOf(Uint8Array.prototype)
      Object.defineProperty(TA, 'buffer', { get() { ran++; for (;;) {} } })
      await kovo.user('alice').fetch('/s', { headers: { 'x-a': new String('q') }, json: { s: new String('w') } })
      await kovo.user('alice').fetch('/b', { method: 'PUT', body: new Uint8Array([0x72, 0x61, 0x77]) })
      console.log('ran', String(ran))
    `)
    assert.deepEqual(notesOf(out), { ran: '0' })
    assert.equal(sent[0]!.headers['x-a'], 'q')
    assert.deepEqual(JSON.parse(sent[0]!.body ?? 'null'), { s: 'w' })
    assert.equal(sent[1]!.bodyBase64, Buffer.from('raw').toString('base64'))
  })

  it('a json body serializes on the host without running realm Date / boxed toJSON hooks', async () => {
    const { out, sent } = await runScript(`
      let ran = 0
      const spin = function () { ran++; for (;;) {} }
      for (const C of [Date, Number, Boolean, String]) C.prototype.toJSON = spin
      Date.prototype.toISOString = spin
      Number.prototype.toString = spin
      Number.prototype.valueOf = spin
      Boolean.prototype.valueOf = spin
      await kovo.user('alice').fetch('/j', {
        method: 'POST',
        json: { d: new Date(5), n: new Number(7), b: new Boolean(true), s: new String('w') },
      })
      console.log('ran', String(ran))
    `)
    assert.deepEqual(notesOf(out), { ran: '0' })
    assert.deepEqual(JSON.parse(sent[0]!.body ?? 'null'), {
      d: '1970-01-01T00:00:00.005Z',
      n: 7,
      b: true,
      s: 'w',
    })
  })

  it('a json body holding a realm function / own toJSON fails closed before any send', async () => {
    const { out, sent } = await runScript(
      `await kovo.user('alice').fetch('/j', { json: { a: { toJSON() { for (;;) {} } } } })`,
      500,
    )
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.ok((out.hint ?? '').includes('args[2].json.a.toJSON is a function'), String(out.hint))
    assert.equal(sent.length, 0)
  })

  it('realm shim carriers still resolve by identity (URLSearchParams query / body)', async () => {
    const { sent } = await runScript(`
      await kovo.user('alice').fetch('/q', { query: new URL('http://x/?w=9').searchParams })
      await kovo.user('alice').fetch('/f', { method: 'POST', body: new URLSearchParams({ c: '3' }) })
    `)
    assert.equal(new URL(sent[0]!.url).search, '?w=9')
    assert.equal(sent[1]!.body, 'c=3')
  })
})

describe('prove realm membrane snapshot: the host normalizer never runs traps or getters', () => {
  const misuse = (fn: () => unknown, re: RegExp) =>
    assert.throws(fn, (e: unknown) => e instanceof ProveSandboxApiMisuseError && re.test(e.message))

  it('a Proxy argument fails closed without running any trap', () => {
    let traps = 0
    const trap = (): never => {
      traps++
      throw new Error('proxy trap ran on the host')
    }
    const handler = { get: trap, ownKeys: trap, getOwnPropertyDescriptor: trap, has: trap }
    const options = new Proxy({ headers: { a: '1' } }, handler)
    misuse(() => normalizeProveHttpCall('alice', '/x', options), /args\[2\] is a Proxy/)
    misuse(() => normalizeProveHttpCall(new Proxy({}, handler)), /args\[0\] is a Proxy/)
    assert.equal(traps, 0)
  })

  it('a getter (terminating, throwing or non-terminating) is never invoked', () => {
    let gets = 0
    for (const get of [
      () => (gets++, 'v'),
      () => {
        gets++
        throw new Error('boom')
      },
    ]) {
      const headers = Object.defineProperty({}, 'x-a', { get, enumerable: true })
      misuse(
        () => normalizeProveHttpCall('alice', '/x', { headers }),
        /args\[2\]\.headers\.x-a is a getter/,
      )
    }
    const spin = Object.defineProperty({}, 'format', {
      get: () => {
        for (;;) gets++
      },
      enumerable: true,
    })
    misuse(() => normalizeBooleanOperandsMintOpts(spin), /opts\.format is a getter/)
    assert.equal(gets, 0)
  })

  it('functions and opaque intrinsics fail closed; records are never coerced into headers', () => {
    misuse(
      () => normalizeProveHttpCall('alice', '/x', { json: { cb: () => 1 } }),
      /args\[2\]\.json\.cb is a function/,
    )
    misuse(
      () => normalizeProveHttpCall('alice', '/x', { json: { p: Promise.resolve(1) } }),
      /args\[2\]\.json\.p is a promise/,
    )
    misuse(
      () => normalizeProveHttpCall('alice', '/x', { headers: { a: { id: 1 } } }),
      /"headers\.a" must be a string, number, or boolean/,
    )
  })

  it('plain strings / headers / JSON bodies snapshot identically into host-owned copies', () => {
    const json = { a: [1, 'two', { three: true }], n: null, d: new Date(0) }
    const call = normalizeProveHttpCall('alice', 'POST /api/items?x=1', {
      headers: { 'x-a': 'v', 'x-n': 2, 'x-b': false },
      cookies: { sid: 'abc' },
      json,
    })
    assert.equal(call.persona, 'alice')
    assert.equal(call.req.method, 'POST')
    assert.equal(call.req.url, '/api/items?x=1')
    assert.deepEqual(call.req.headers, {
      'x-a': 'v',
      'x-n': '2',
      'x-b': 'false',
      cookie: 'sid=abc',
    })
    assert.equal(JSON.stringify(call.req.json), JSON.stringify(json))
    assert.notEqual(call.req.json, json, 'the host reads its own copy, never the script object')
    const shared = { k: 'v' }
    const cyclic: Record<string, unknown> = { shared, again: shared }
    cyclic['self'] = cyclic
    const fail = (problem: string) => new Error(problem)
    const out = snapshotRealmInput(cyclic, 'args', NO_REALM_HANDLES, fail) as typeof cyclic
    assert.equal(out['self'], out, 'cycles survive the snapshot')
    assert.equal(out['shared'], out['again'], 'shared references stay shared')
    const sent = normalizeProveHttpCall('alice', '/x', { json: { shared, again: shared } }).req
      .json as typeof cyclic
    assert.equal(sent['shared'], sent['again'], 'a json body keeps shared references shared')
    misuse(
      () => normalizeProveHttpCall('alice', '/x', { json: cyclic }),
      /"json" is not JSON-serializable \(cyclic value\)/,
    )
  })

  it('byte bodies and URLSearchParams carriers snapshot unchanged', () => {
    const bytes = new Uint8Array([1, 2, 3])
    const call = normalizeProveHttpCall('alice', 'PUT /b', { body: bytes })
    assert.equal(call.req.bodyBase64, Buffer.from([1, 2, 3]).toString('base64'))
    const text = normalizeProveHttpCall('alice', 'PUT /b', {
      body: new URLSearchParams({ a: '1' }),
    })
    assert.equal(text.req.body, 'a=1')
  })
})

describe('prove realm membrane snapshot: host dispatch entries (prepareExchange, kovo.ws)', () => {
  /** A proof round whose transport records every send (none may happen on a refused hop). */
  function dispatchRound() {
    const sent: string[] = []
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      runId: 'realm-snapshot-dispatch',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async (_persona, req) => {
        sent.push(req.url)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const io = PROOF_ROUND_IO
    const { state } = openRoundSandbox(core, 1, 1, { args: {} }, new Set(), new Map(), [], io, null)
    return { core, state, sent }
  }

  async function refused(req: unknown, problem: RegExp): Promise<void> {
    const { core, state, sent } = dispatchRound()
    const prepared = prepareExchange(core, state, 'alice', req as { url: string }, false)
    await assert.rejects(prepared, (err: unknown) => {
      assert.ok(err instanceof ProveSandboxApiMisuseError, String(err))
      assert.equal(err.reasonCode, 'sandbox_api_misuse')
      assert.match(err.message, problem)
      return true
    })
    assert.deepEqual(sent, [], 'a refused hop never reaches the wire')
  }

  it('a getter / Proxy trap / own toString reaching prepareExchange never runs on the host', async () => {
    let ran = 0
    // Counting + throwing (never spinning): a regression fails fast here instead of hanging the suite.
    const spin = (): never => {
      ran++
      throw new Error('script code ran on the host queue')
    }
    const headers = Object.defineProperty({}, 'x-a', { get: spin, enumerable: true })
    await refused({ url: '/api/items', headers }, /req\.headers\.x-a is a getter/)
    const trap = new Proxy({ url: '/api/items' }, { get: spin, ownKeys: spin })
    await refused(trap, /req is a Proxy/)
    const boom = { toString: () => (ran++, 'x'), valueOf: () => (ran++, 1) }
    await refused({ url: '/api/items', headers: { 'x-a': boom } }, /x-a\.toString is a function/)
    await refused(
      { url: '/api/items', json: { p: Promise.resolve(1) } },
      /req\.json\.p is a promise/,
    )
    await refused({ url: '/api/items', json: { cb: spin } }, /req\.json\.cb is a function/)
    await refused({ url: '/api/items', json: { toJSON: spin } }, /req\.json\.toJSON is a function/)
    assert.equal(ran, 0, 'no script code ran outside the realm watchdog')
  })

  it('a json body with dates / boxed primitives serializes from host-owned copies', async () => {
    const { core, state } = dispatchRound()
    const d = new Date(5)
    let ran = 0
    Object.defineProperty(d, 'toJSON', { value: () => (ran++, 'script'), enumerable: false })
    const json = { d, n: Object(7) as object, b: Object(false) as object }
    const prepared = await prepareExchange(core, state, 'alice', { url: '/api/items', json }, false)
    assert.equal(prepared.rawBody, '{"d":"1970-01-01T00:00:00.005Z","n":7,"b":false}')
    assert.equal(ran, 0, 'an own toJSON on a crossing Date never runs on the host')
  })

  it('plain host requests prepare unchanged from a host-owned copy', async () => {
    const { core, state } = dispatchRound()
    const req = { method: 'post', url: '/api/items', headers: { 'x-a': 'v' }, json: { a: [1] } }
    const prepared = await prepareExchange(core, state, 'alice', req, false)
    assert.notEqual(prepared.rawReq, req, 'the hop reads its own copy, never the caller object')
    assert.equal(prepared.method, 'POST')
    assert.equal(prepared.rawHeaders['x-a'], 'v')
    assert.equal(prepared.rawBody, '{"a":[1]}')
  })

  it('kovo.ws: an own toString never runs on the host; a throwing getter stays a script error', async () => {
    const spun = await runScript(
      `await kovo.ws('alice', { url: '/ws', headers: { 'x-a': { toString() { for (;;) {} } } } })`,
      500,
    )
    assert.equal(spun.out.reasonCode, 'sandbox_api_misuse')
    assert.ok(
      (spun.out.hint ?? '').includes('args[1].headers.x-a.toString is a function'),
      String(spun.out.hint),
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'spinning-ws-header-tostring',
      ms: spun.elapsedMs,
      budgetMs: 5_000,
    })
    const thrown = await runScript(`
      try { await kovo.ws('alice', { url: '/ws', get headers() { throw new Error('boom') } }) } catch (e) {
        console.log('msg', e.message)
      }
    `)
    assert.deepEqual(notesOf(thrown.out), { msg: 'boom' })
  })
})

/** `v`'s prototype chain ends at the HOST `Object.prototype` (a realm object's ends at its realm's own). */
function hostOwned(v: object): boolean {
  for (
    let p = Object.getPrototypeOf(v) as object | null;
    p !== null;
    p = Object.getPrototypeOf(p)
  ) {
    if (p === Object.prototype) return true
  }
  return false
}

/** Every object reachable from `root` (own enumerable values, Map / Set members) that is NOT host-owned. */
function realmObjectsIn(root: unknown): string[] {
  const found: string[] = []
  const seen = new Set<object>()
  const walk = (v: unknown, at: string): void => {
    if (v === null || typeof v !== 'object' || seen.has(v)) return
    seen.add(v)
    if (!hostOwned(v)) found.push(at)
    if (v instanceof Map) for (const [k, m] of v) (walk(k, `${at}<key>`), walk(m, `${at}.get()`))
    else if (v instanceof Set) for (const m of v) walk(m, `${at}<member>`)
    else for (const key of Object.keys(v)) walk((v as Record<string, unknown>)[key], `${at}.${key}`)
  }
  walk(root, 'arg')
  return found
}

describe('prove realm membrane snapshot: realm built-ins and Blob / FormData never cross by reference', () => {
  const captured: unknown[] = []
  const realm = buildProveSandboxGlobals(
    { capture: (v: unknown) => void captured.push(v) },
    {},
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
  realm['hits'] = 0
  new Script(
    `const form = new FormData()
     form.append('a', 'b')
     form.append('f', new Blob(['xyz'], { type: 'text/plain' }), 'f.txt')
     kovo.capture({
       date: new Date(5), map: new Map([['k', { n: 1 }]]), set: new Set([1]), re: /a+b/gi, boxed: new String('s'),
       bytes: new Uint8Array([1, 2]), buf: Buffer.from('hi'), err: new TypeError('bad'), promise: Promise.resolve(1),
       weak: new WeakMap(), blob: new Blob(['hello'], { type: 'text/plain' }), form,
     })
     // After the crossing: every realm hook the host could reach at dispatch / formatting time counts a hit.
     // (A prototype the realm toolkit froze stays untouched: it cannot carry a script hook in the first place.)
     globalThis.patched = []
     for (const C of [Date, Map, Set, RegExp, Uint8Array, Error, Promise, Object, Array]) {
       if (!Object.isExtensible(C.prototype)) continue
       Object.defineProperty(C.prototype, 'toJSON', { value() { globalThis.hits++; return 'patched' }, configurable: true })
       globalThis.patched.push(C.name)
     }
     Array.prototype.map = function () { globalThis.hits++; return [] }
     Uint8Array.prototype.slice = function () { globalThis.hits++; return new Uint8Array(0) }
     form.append('late', 'x')`,
    { filename: 'membrane-built-ins.js' },
  ).runInContext(realm)
  const arg = captured[0] as Record<string, unknown>

  it('every reachable built-in is host-owned (a snapshot); Blob / FormData cross as registry-resolved shims', () => {
    assert.equal(captured.length, 1)
    const { blob, form, ...data } = arg
    assert.deepEqual(realmObjectsIn(data), [])
    assert.ok(isRealmBinaryShim(blob as object) && isRealmBinaryShim(form as object))
    assert.ok(arg['date'] instanceof Date && arg['date'].getTime() === 5)
    assert.ok(arg['map'] instanceof Map)
    assert.deepEqual(arg['map'].get('k'), { n: 1 })
    assert.ok(arg['set'] instanceof Set && arg['set'].has(1))
    assert.ok(arg['re'] instanceof RegExp)
    assert.deepEqual([arg['re'].source, arg['re'].flags], ['a+b', 'gi'])
    assert.equal(arg['boxed'], 's')
    assert.deepEqual([...(arg['bytes'] as Uint8Array)], [1, 2])
    assert.deepEqual([...(arg['buf'] as Uint8Array)], [104, 105])
    assert.ok(arg['err'] instanceof Error)
    assert.deepEqual([arg['err'].name, arg['err'].message], ['TypeError', 'bad'])
    assert.ok(arg['promise'] instanceof Promise && arg['weak'] instanceof WeakMap)
  })

  it('formatting the snapshot never runs a patched realm prototype hook', () => {
    // The pin is live only while the realm built-ins carrying data stay patchable.
    assert.deepEqual(
      Array.from(realm['patched'] as string[]).filter(n =>
        ['Date', 'Map', 'RegExp', 'Uint8Array'].includes(n),
      ),
      ['Date', 'Map', 'RegExp', 'Uint8Array'],
    )
    const text = JSON.stringify(arg)
    assert.ok(!text.includes('patched'), text)
    assert.equal(realm['hits'], 0)
  })

  it('Blob / FormData resolve from the host snapshot the realm pushed: no realm reader runs at dispatch', () => {
    const form = valueOf(realmBodyCarrierOf({ body: arg['form'] }))
    const blob = valueOf(realmBodyCarrierOf({ body: arg['blob'] }))
    assert.equal(realm['hits'], 0, 'a realm reader / patched intrinsic ran on the host at dispatch')
    assert.deepEqual(form.raw['multipart'], [
      { name: 'a', value: 'b' },
      { name: 'f', value: 'xyz', filename: 'f.txt', contentType: 'text/plain' },
      { name: 'late', value: 'x' },
    ])
    assert.equal(Buffer.from(blob.raw['body'] as Uint8Array).toString('utf8'), 'hello')
    assert.equal(form.kind, 'untyped')
    assert.equal(blob.kind === 'typed_bytes' && blob.contentType, 'text/plain')
  })
})

describe('prove realm membrane: live page arguments run script code only under the round watchdog', () => {
  /** One explore script over a live page; every load or action reaching the browser port lands in `reached`. */
  async function pageRound(script: string, timeoutMs = 30_000) {
    const reached: unknown[] = []
    const port = withRenderedLivePages(
      {
        visitPage: async (_persona, url) => {
          reached.push(url)
          throw new Error('port reached')
        },
      },
      undefined,
      (_persona, actions) => {
        reached.push(actions)
        throw new Error('port reached')
      },
    )
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'realm-live-page',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      browserPort: {
        kind: 'bound',
        forRound: () => port,
        crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
        crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
      },
    })
    return { out: await host.runExploreScript({ script, timeoutMs }), reached }
  }
  const PAGE = "const page = await kovo.user('alice').newPage();"

  it('a Proxy url or a patched realm built-in fails closed without running script code', async () => {
    const hostile = [
      [
        `await page.goto(new Proxy({}, { get() { globalThis.hits++; return 'a' } }))`,
        /^url must be a non-empty string/,
      ],
      [
        `Object.defineProperty(Date.prototype, 'name', { get() { globalThis.hits++; return 'a' } });
         await page.locator('#f').setInputFiles([new Date(0)])`,
        /files\[0\] needs string name, mimeType and a Uint8Array buffer/,
      ],
      [
        `await page.locator({ toString() { globalThis.hits++; return '#go' } }).click()`,
        /selector must be a string/,
      ],
    ] as const
    for (const [call, problem] of hostile) {
      const { out, reached } = await pageRound(
        `${PAGE} globalThis.hits = 0
         try { ${call} } catch (e) { return [globalThis.hits, e.name, e.message] }`,
      )
      assert.equal(out.ok, true, JSON.stringify(out.error))
      const [hits, name, message] = out.returnValue as readonly unknown[]
      assert.equal(name, 'ProveSandboxApiMisuseError', `${call}: ${JSON.stringify(out)}`)
      assert.match(String(message).replace(/^live page: /, ''), problem)
      assert.equal(hits, 0, `a hook ran: ${call}`)
      assert.deepEqual(reached, [])
    }
  })

  for (const [what, call] of [
    ['newPage options getter', `kovo.user('alice').newPage({ get viewport() { for (;;) {} } })`],
    ['goto url Proxy trap', `page.goto(new Proxy({}, { ownKeys() { for (;;) {} } }))`],
    ['goto options getter', `page.goto('/', { get timeout() { for (;;) {} } })`],
    [
      'file getter',
      `page.locator('#f').setInputFiles([{ get name() { for (;;) {} }, mimeType: 'text/plain', buffer: Buffer.from('x') }])`,
    ],
    [
      'file Proxy trap',
      `page.locator('#f').setInputFiles([new Proxy({ name: 'a' }, { get() { for (;;) {} } })])`,
    ],
  ] as const)
    it(`a never-returning ${what} is ended by the round deadline, never on the host stack`, async () => {
      const { out, reached } = await pageRound(`${PAGE} await ${call}`, 400)
      assert.equal(out.ok, false, JSON.stringify(out))
      assert.equal(out.error?.reasonCode, 'sandbox_timeout', JSON.stringify(out.error))
      assert.deepEqual(reached, [])
    })

  it('plain arguments still reach the port', async () => {
    const { out, reached } = await pageRound(`${PAGE} await page.locator('#go').click()`)
    assert.equal(out.error?.message, 'port reached')
    assert.deepEqual(reached, [[{ kind: 'click', selector: '#go' }]])
  })
})

describe('prove realm membrane snapshot: static guard', () => {
  /** Every reference to `param` inside `fn` (by identifier name, excluding the declaration itself). */
  function referencesOf(fn: ts.FunctionDeclaration, param: string): ts.Identifier[] {
    const refs: ts.Identifier[] = []
    const visit = (node: ts.Node): void => {
      if (ts.isIdentifier(node) && node.text === param && !ts.isParameter(node.parent))
        refs.push(node)
      ts.forEachChild(node, visit)
    }
    if (fn.body) visit(fn.body)
    return refs
  }

  /** Script-boundary entries: (file, function, index of the parameter carrying raw script input). */
  const SCRIPT_ENTRIES = [
    ['src/server/verify/coding-prove/prove-sandbox-api.ts', 'normalizeHttpArgs', 0],
    [
      'src/server/verify/coding-prove/prove-boolean-operands-opts.ts',
      'normalizeBooleanOperandsMintOpts',
      0,
    ],
    ['src/server/verify/coding-prove/prove-host-dispatch.ts', 'prepareHop', 3],
    ['src/server/verify/coding-prove/prove-ws-dispatch.ts', 'runProveWebsocket', 1],
  ] as const

  it('script-entry normalizers read their raw script input only through snapshotRealmInput', () => {
    for (const [file, name, index] of SCRIPT_ENTRIES) {
      const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
      let fn: ts.FunctionDeclaration | undefined
      sf.forEachChild(node => {
        if (ts.isFunctionDeclaration(node) && node.name?.text === name) fn = node
      })
      assert.ok(fn, `${name} exists in ${file}`)
      const param = fn.parameters[index]!.name
      assert.ok(ts.isIdentifier(param))
      const snapshotted = referencesOf(fn, param.text).filter(ref => {
        const call = ref.parent
        return (
          ts.isCallExpression(call) &&
          call.arguments[0] === ref &&
          ts.isIdentifier(call.expression) &&
          call.expression.text === 'snapshotRealmInput'
        )
      })
      const unguarded = referencesOf(fn, param.text).filter(ref => {
        const parent = ref.parent
        // `x === undefined` is an identity check: it never reads or coerces the script value.
        return !(
          snapshotted.includes(ref) ||
          (ts.isBinaryExpression(parent) &&
            parent.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
            parent.right.kind === ts.SyntaxKind.Identifier &&
            (parent.right as ts.Identifier).text === 'undefined')
        )
      })
      assert.equal(snapshotted.length, 1, `${name} snapshots its script input exactly once`)
      assert.deepEqual(
        unguarded.map(r => sf.getLineAndCharacterOfPosition(r.getStart()).line + 1),
        [],
        `${name} never reads its raw script input outside snapshotRealmInput`,
      )
    }
  })
})
