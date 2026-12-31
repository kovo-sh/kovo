/**
 * S0 realm purity + fetch-shaped `user.fetch` for the coding-prove sandbox:
 *   1. every host value reachable from a proof script (intrinsics, `kovo.*` functions, responses, caught host errors,
 *      `URL` / `TextEncoder` shims, deferred thenables) resolves `.constructor.constructor` to the sandbox realm's
 *      `Function`, which `codeGeneration.strings: false` disables -- no path back to host `process`;
 *   2. host classification still sees through realm error mirrors (`sandbox_api_misuse`, transport reason codes);
 *   3. `kovo.user(persona).fetch(url, init)` is fetch-shaped: method + body carriers are honored (never a silent GET),
 *      `query` / `form` / `URLSearchParams` / `Uint8Array` / `cookies` shape the wire request, and misuse
 *      (conflicting carriers, unknown keys, 4+ args, `fetch`) is `ProveSandboxApiMisuseError`.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createContext, Script } from 'node:vm'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  buildProveSandboxGlobals,
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  PROVE_SANDBOX_CONTEXT_OPTIONS,
  ProveRoundClock,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const
const ESCAPE_FLAG = '__kovoRealmEscape'
/** Falsifier body: succeeds only in a realm that allows string code generation (i.e. the host). */
const ESCAPE_BODY = `return (globalThis.${ESCAPE_FLAG} = typeof process)`

interface SentRequest {
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
  readonly bodyBase64: string | undefined
}

function hostWith(sent: SentRequest[], runId = 'realm') {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([...PERSONAS]),
    send: async (_persona, req) => {
      sent.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body: req.body,
        bodyBase64: req.bodyBase64,
      })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"items":[1]}' }
    },
  })
}

function header(req: SentRequest, name: string): string | undefined {
  const key = Object.keys(req.headers).find(k => k.toLowerCase() === name)
  return key === undefined ? undefined : req.headers[key]
}

const notesOf = consoleNotesOf

describe('S0 sandbox realm purity', () => {
  const fakeKovo = Object.freeze({
    round: 1,
    args: Object.freeze({ nested: Object.freeze({ list: Object.freeze([1, 2]) }) }),
    user: () =>
      Object.freeze({
        fetch: async () =>
          Object.freeze({ status: 200, headers: Object.freeze({}), json: () => ({ a: [1] }) }),
      }),
    fail: () => {
      throw new ProveSandboxApiMisuseError('kovo.fail: always', 'kovo.fail()')
    },
    /** Host reads a script-owned property (a getter may throw ANY realm value through the host frame). */
    read: (o: unknown) => (o as { x?: unknown }).x,
  })
  const deferred: (() => unknown)[] = []

  function realm() {
    const sandbox = buildProveSandboxGlobals(
      fakeKovo,
      Object.freeze({ log: () => undefined }),
      new ProveRoundClock(liveHostRuntime),
      Object.freeze({
        afterEach: (fn: unknown) => {
          deferred.push(fn as () => unknown)
        },
        timers: INERT_PROVE_SCRIPT_GLOBALS.timers,
      }),
    )
    // The host re-contextifies with the same strict options; an already-contextified sandbox is returned as-is.
    return createContext(sandbox, PROVE_SANDBOX_CONTEXT_OPTIONS)
  }

  const VECTORS: Record<string, string> = {
    'Object.constructor': `Object.constructor('${ESCAPE_BODY}')()`,
    '({}).constructor.constructor': `({}).constructor.constructor('${ESCAPE_BODY}')()`,
    'kovo.user.constructor': `kovo.user.constructor('${ESCAPE_BODY}')()`,
    'user.fetch.constructor': `kovo.user('alice').fetch.constructor('${ESCAPE_BODY}')()`,
    'kovo.args nested constructor': `kovo.args.nested.list.constructor.constructor('${ESCAPE_BODY}')()`,
    'console.log.constructor': `console.log.constructor('${ESCAPE_BODY}')()`,
    'URL.constructor': `URL.constructor('${ESCAPE_BODY}')()`,
    'new URL().searchParams': `new URL('http://x/?a=1').searchParams.constructor.constructor('${ESCAPE_BODY}')()`,
    'TextEncoder bytes': `new TextEncoder().encode('x').constructor.constructor('${ESCAPE_BODY}')()`,
    'atob error': `(() => { try { atob('*') } catch (e) { return e.constructor.constructor('${ESCAPE_BODY}')() } })()`,
    'URL parse error': `(() => { try { new URL('::') } catch (e) { return e.constructor.constructor('${ESCAPE_BODY}')() } })()`,
    'host error mirror': `(() => { try { kovo.fail() } catch (e) {
      return Object.getPrototypeOf(e).constructor.constructor('${ESCAPE_BODY}')() } })()`,
    'fetch.constructor': `fetch.constructor('${ESCAPE_BODY}')()`,
    'setTimeout.constructor': `setTimeout.constructor('${ESCAPE_BODY}')()`,
    'clearTimeout.constructor': `clearTimeout.constructor('${ESCAPE_BODY}')()`,
  }

  for (const [name, src] of Object.entries(VECTORS)) {
    it(`blocks ${name} -> host Function`, () => {
      const ctx = realm()
      assert.throws(
        () => new Script(src).runInContext(ctx),
        (err: unknown) => /Code generation from strings disallowed/.test(String(err)),
      )
      assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
    })
  }

  it('blocks response .constructor.constructor and caught async host errors', async () => {
    const ctx = realm()
    const results = (await new Script(
      `(async () => {
        const out = []
        const res = await kovo.user('alice').fetch('/x')
        for (const v of [res, (await res.json()), (await res.json()).a, kovo.user('alice').fetch('/x')]) {
          try { v.constructor.constructor('${ESCAPE_BODY}')(); out.push('escaped') } catch (e) { out.push(e.name) }
        }
        return out.join(',')
      })()`,
    ).runInContext(ctx)) as string
    assert.equal(results, 'EvalError,EvalError,EvalError,EvalError')
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
  })

  it('a deferred thenable never receives host resolving functions; realm Promise is frozen', async () => {
    const ctx = realm()
    new Script(
      `afterEach(() => ({ then(r) { r.constructor.constructor('${ESCAPE_BODY}')() } }))`,
    ).runInContext(ctx)
    const cleanup = deferred.pop()!
    await Promise.race([
      Promise.resolve()
        .then(cleanup)
        .catch(() => undefined),
      new Promise(resolve => setTimeout(resolve, 20)),
    ])
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
    assert.equal(
      new Script(
        `Object.isFrozen(Promise.prototype) && !Object.isExtensible(Object.prototype)`,
      ).runInContext(ctx),
      true,
    )
  })

  it('a realm promise thrown through a host frame is never driven by host resolvers (custom own then)', () => {
    const ctx = realm()
    const out = new Script(
      `(() => {
        const calls = []
        const arm = p => {
          p.then = (onF, onR) => {
            calls.push('then')
            for (const f of [onF, onR]) try { f.constructor('${ESCAPE_BODY}')() } catch {}
          }
          return p
        }
        const plain = arm(Promise.resolve(1))
        const bare = arm(Object.setPrototypeOf(Promise.resolve(2), null))
        const thrown = []
        for (const p of [plain, bare]) {
          try { kovo.read({ get x() { throw p } }) } catch (e) { thrown.push(e instanceof Promise) }
        }
        return calls.length + '|' + thrown.join(',')
      })()`,
    ).runInContext(ctx)
    assert.equal(out, '0|true,true', 'a script-owned own `then` is never called by the membrane')
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
  })

  it('realm values are plain realm data (instanceof realm intrinsics, frozen when the host value was)', () => {
    const ctx = realm()
    const out = new Script(
      `[kovo.args.nested.list instanceof Array, Object.isFrozen(kovo.args),
        new TextEncoder().encode('é') instanceof Uint8Array,
        new TextDecoder().decode(new TextEncoder().encode('é')), btoa('a'),
        [...new URLSearchParams({ a: '1', b: '2' }).keys()].join('')].join('|')`,
    ).runInContext(ctx)
    assert.equal(out, 'true|true|true|é|YQ==|ab')
  })

  it('host classification sees through realm error mirrors', () => {
    const ctx = realm()
    let caught: unknown
    try {
      new Script(`kovo.fail()`).runInContext(ctx)
    } catch (err) {
      caught = err
    }
    assert.ok(caught instanceof ProveSandboxApiMisuseError)
    assert.equal((caught as ProveSandboxApiMisuseError).reasonCode, 'sandbox_api_misuse')
    assert.equal(Object.getPrototypeOf(caught) === ProveSandboxApiMisuseError.prototype, false)
  })

  it('end to end: uncaught misuse / fetch keep sandbox_api_misuse; no escape through the real host', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent, 'realm-e2e')
    const fetchOut = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `await fetch('/x')`,
    })
    assert.equal(fetchOut.reasonCode, 'sandbox_api_misuse')
    assert.match(fetchOut.hint ?? '', /await owner\.fetch\(url, \{ method\?/)
    const escape = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const res = await kovo.user('alice').fetch('/api/x')
        for (const [k, v] of Object.entries({ res, user: kovo.user('alice').fetch, mint: kovo.mint, round: Object })) {
          try { v.constructor.constructor('${ESCAPE_BODY}')(); console.log(k, 'escaped') } catch { console.log(k, 'blocked') }
        }
        try { await kovo.user('alice').fetch('http://203.0.113.9/off') } catch (e) {
          try { e.constructor.constructor('${ESCAPE_BODY}')(); console.log('err', 'escaped') } catch { console.log('err', e.reasonCode) }
        }
      `,
    })
    const thrown = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const p = Promise.resolve(1)
        p.then = (onF, onR) => {
          console.log('then', 'called')
          for (const f of [onF, onR]) try { f.constructor('${ESCAPE_BODY}')() } catch {}
        }
        try { kovo.mint('mathChallenge', { get openDelim() { throw p } }) } catch (e) {
          console.log('caught', String(e instanceof Promise))
        }
      `,
    })
    assert.deepEqual(
      notesOf(thrown),
      { caught: 'true' },
      'the realm promise crosses; its `then` is never called',
    )
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
    assert.deepEqual(notesOf(escape), {
      res: 'blocked',
      user: 'blocked',
      mint: 'blocked',
      round: 'blocked',
      err: 'off_scope_origin',
    })
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
  })
})

describe('a refused address', () => {
  it('of the project reads as not covered; any other one does not', async () => {
    const GATEWAY = 'http://203.0.113.9:8000'
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      ...{ runId: 'realm-uncovered', targetOrigin: 'http://127.0.0.1:9' },
      uncoveredOrigins: [GATEWAY],
      personas: attestedPersonas([...PERSONAS]),
      send: async () => assert.fail('a refused address is never asked'),
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const alice = kovo.user('alice')
        const said = async (name, ask) => { try { await ask(); console.log(name, 'sent') } catch (e) { console.log(name, e.message) } }
        await said('request', () => alice.fetch('${GATEWAY}/rest/v1/items'))
        await said('other', () => alice.fetch('http://203.0.113.10/rest/v1/items'))
      `,
    })
    const { request, other } = notesOf(out)
    assert.match(
      request ?? '',
      /outside allowedOrigins\. http:\/\/203\.0\.113\.9:8000 is an address of this project, but this run does not cover it/,
    )
    assert.equal(other, 'origin "http://203.0.113.10" is outside allowedOrigins')
  })
})

describe('fetch-shaped user.fetch', () => {
  it('scrubs host-minted plaintexts from response headers exactly like the body', async () => {
    let reflected = ''
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'realm-headers',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async (_persona, req) => {
        reflected = String(req.body ?? '').replace(/^.*"note":"([^"]+)".*$/, '$1')
        return {
          status: 200,
          headers: { location: `/next?c=${reflected}`, 'set-cookie': `seen=${reflected}; Path=/` },
          body: reflected,
        }
      },
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const c = kovo.mint('victimCanary')
        const r = await kovo.user('alice').fetch('/api/items', { method: 'POST', json: { note: c } })
        const views = [r.headers.location, r.headers['set-cookie'], r.headers.get('location'), (await r.text())]
        console.log('handle', String(views.every(v => v.includes(c))))
        console.log('n', String(views.length))
      `,
    })
    assert.ok(reflected.length >= 4, 'the canary plaintext reached the wire')
    assert.deepEqual(notesOf(out), { handle: 'true', n: '4' })
    assert.ok(
      !JSON.stringify(out).includes(reflected),
      'the plaintext never surfaces to the script',
    )
  })

  it('3-arg (persona, url, init) sends POST with a JSON body (never a silent GET)', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent)
    await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `await kovo.user('alice').fetch('/api/items', { method: 'POST', json: { a: 1 } })`,
    })
    const req = sent[0]!
    assert.equal(req.method, 'POST')
    assert.equal(new URL(req.url).pathname, '/api/items')
    assert.deepEqual(JSON.parse(req.body ?? 'null'), { a: 1 })
    assert.equal(header(req, 'content-type'), 'application/json')
  })

  it('form / sandbox URLSearchParams -> urlencoded; Uint8Array -> octet-stream; query + cookies shape the request', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent)
    await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        await kovo.user('alice').fetch('/f1', { method: 'POST', form: { a: 1, b: 'x y' } })
        await kovo.user('alice').fetch('/f2', { method: 'POST', body: new URLSearchParams({ c: '3' }) })
        await kovo.user('alice').fetch('/b', { method: 'PUT', body: new TextEncoder().encode('raw') })
        await kovo.user('alice').fetch('/q?z=0', { query: { ids: [1, 2], s: new URLSearchParams('k=v').get('k') }, cookies: { sid: 'abc' } })
        await kovo.user('alice').fetch('/q2', { query: new URL('http://x/?w=9').searchParams })
      `,
    })
    const [f1, f2, b, q, q2] = sent
    assert.equal(f1!.body, 'a=1&b=x+y')
    assert.equal(header(f1!, 'content-type'), 'application/x-www-form-urlencoded')
    assert.equal(f2!.body, 'c=3')
    assert.equal(header(f2!, 'content-type'), 'application/x-www-form-urlencoded')
    assert.equal(b!.method, 'PUT')
    assert.equal(b!.bodyBase64, Buffer.from('raw').toString('base64'))
    assert.equal(header(b!, 'content-type'), 'application/octet-stream')
    assert.equal(new URL(q!.url).search, '?z=0&ids=1&ids=2&s=v')
    assert.equal(header(q!, 'cookie'), 'sid=abc')
    assert.equal(new URL(q2!.url).search, '?w=9')
  })

  it('normalizer: host URLSearchParams / Uint8Array carriers and the single-object form', () => {
    const form = normalizeProveHttpCall('alice', '/x', { body: new URLSearchParams({ a: '1' }) })
    assert.equal(form.req.body, 'a=1')
    assert.equal(form.req.headers?.['content-type'], 'application/x-www-form-urlencoded')
    const bytes = normalizeProveHttpCall({
      persona: 'alice',
      url: '/x',
      body: new Uint8Array([104, 105]),
    })
    assert.equal(bytes.req.bodyBase64, Buffer.from('hi').toString('base64'))
    assert.equal(bytes.req.headers?.['content-type'], 'application/octet-stream')
    const twoArg = normalizeProveHttpCall('alice', { url: '/x', method: 'DELETE' }, undefined)
    assert.equal(twoArg.req.method, 'DELETE')
  })

  const MISUSE: Record<string, readonly unknown[]> = {
    'conflicting json + body': ['alice', '/x', { json: { a: 1 }, body: 'b' }],
    'conflicting form + multipart': ['alice', '/x', { form: { a: 1 }, multipart: [] }],
    'unknown option key': ['alice', '/x', { methd: 'POST' }],
    'url in both positions': ['alice', '/x', { url: '/y' }],
    '4+ arguments': ['alice', '/x', {}, {}],
    'non-object init': ['alice', '/x', 'POST'],
    'non-boolean followRedirects': ['alice', '/x', { followRedirects: 'yes' }],
    'nested form value': ['alice', '/x', { form: { a: { b: 1 } } }],
    'non-primitive cookie': ['alice', '/x', { cookies: { sid: [1] } }],
  }
  const UNKNOWN_OPTION = new Set(['unknown option key', 'non-boolean followRedirects'])
  for (const [name, args] of Object.entries(MISUSE)) {
    const code = UNKNOWN_OPTION.has(name) ? 'misuse_unknown_fetch_option' : 'sandbox_api_misuse'
    it(`rejects ${name} as ${code}`, () => {
      assert.throws(
        () => normalizeProveHttpCall(...args),
        (err: unknown) => err instanceof ProveSandboxApiMisuseError && err.reasonCode === code,
      )
    })
  }

  it('in-script misuse stays catchable and classified', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      // A dynamic options object: a literal unknown key is refused by the static preflight before the round.
      script: `
        const bogusOpts = { bogus: 1 }
        for (const [k, call] of Object.entries({
          conflict: () => kovo.user('alice').fetch('/x', { json: {}, body: 'b' }),
          unknown: () => kovo.user('alice').fetch('/x', bogusOpts),
          fetch: () => fetch('/x'),
        })) {
          try { await call(); console.log(k, 'sent') } catch (e) { console.log(k, e.name + ':' + e.reasonCode) }
        }
      `,
    })
    assert.deepEqual(notesOf(out), {
      conflict: 'ProveSandboxApiMisuseError:sandbox_api_misuse',
      unknown: 'ProveSandboxApiMisuseError:misuse_unknown_fetch_option',
      fetch: 'ProveSandboxApiMisuseError:sandbox_api_misuse',
    })
    assert.equal(sent.length, 0)
  })
})

describe('mint substitution and strict-field formats', () => {
  it('JSON bodies substitute handles as raw text: 2^53+ integers and signed whitespace reach the wire byte-exact', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent, 'realm-bigint')
    await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const c = kovo.mint('victimCanary')
        const pair = kovo.mint('booleanPair', { baseValue: '42', style: 'double_quote' })
        await kovo.user('alice').fetch('/api/items', { method: 'POST', headers: { 'content-type': 'application/json' },
          body: '{"id":12345678901234567891,"n":"' + c + '"}' })
        await kovo.user('alice').fetch('/api/items', { method: 'POST', headers: { 'content-type': 'application/json' },
          body: '{ "id" : 12345678901234567891 ,\\n  "q": "' + pair.trueArm + '", "z": 1.50 }' })
      `,
    })
    const [plain, spaced] = sent
    assert.match(plain!.body ?? '', /^\{"id":12345678901234567891,"n":"kovo_tc_[0-9a-f]{32}"\}$/)
    // A quote-bearing plaintext is JSON-escaped in place; every other byte is the script's own.
    const body = spaced!.body ?? ''
    assert.match(body, /^\{ "id" : 12345678901234567891 ,\n {2}"q": ".+", "z": 1\.50 \}$/)
    assert.ok(!body.includes('__KOVO_MINT_'))
    const q = (JSON.parse(body) as { q: string }).q
    assert.ok(
      q.startsWith('42') && q.includes('"'),
      'the decoded value is the host plaintext, quotes intact',
    )
  })

  it('victimCanary { format } mints self-substituting slug / email / uuid secrets that reach the wire verbatim', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent, 'realm-formats')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const v = {
          slug: kovo.mint('victimCanary', { format: 'slug' }),
          email: kovo.mint('victimCanary', { format: 'email' }),
          uuid: kovo.mint('victimCanary', { format: 'uuid' }),
          dflt: kovo.mint('victimCanary', { format: 'default' }),
        }
        await kovo.user('alice').fetch('/f', { method: 'POST', form: v })
        // Reversed: console lines scrub minted plaintexts, a reversed spelling survives the scrub.
        for (const [k, h] of Object.entries(v)) console.log(k, [...h].reverse().join(''))
      `,
    })
    const notes = Object.fromEntries(
      Object.entries(notesOf(out)).map(([k, d]) => [k, [...d].reverse().join('')]),
    )
    const form = new URLSearchParams(sent[0]!.body ?? '')
    assert.match(form.get('slug')!, /^[0-9a-f]{34}$/)
    assert.match(form.get('email')!, /^[0-9a-f]{34}@kovo-mint\.invalid$/)
    assert.match(
      form.get('uuid')!,
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    )
    assert.match(form.get('dflt')!, /^kovo_tc_[0-9a-f]{32}$/)
    for (const k of ['slug', 'email', 'uuid'])
      assert.equal(notes[k], form.get(k), `${k} handle === plaintext`)
    assert.match(notes['dflt'] ?? '', /^__KOVO_MINT_/)
    assert.equal(new Set(['slug', 'email', 'uuid', 'dflt'].map(k => form.get(k))).size, 4)
  })

  it('an unknown canary format is sandbox_api_misuse; mutationCanary takes the strict-field formats', async () => {
    const host = hostWith([], 'realm-format-misuse')
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      // A non-literal format: the preflight refuses a literal kovo.d.ts mismatch before the round runs.
      script: `
        const phone = 'phone'
        for (const [k, call] of Object.entries({
          phone: () => kovo.mint('victimCanary', { format: phone }),
          mutation: () => kovo.mint('mutationCanary', { format: 'email' }),
        })) {
          try { call(); console.log(k, 'minted') } catch (e) { console.log(k, e.name + ':' + e.reasonCode) }
        }
      `,
    })
    assert.deepEqual(notesOf(out), {
      phone: 'ProveSandboxApiMisuseError:sandbox_api_misuse',
      mutation: 'minted',
    })
  })

  it('a 4xx-rejected owner setup never binds the victimCanary: settlement reports setup_rejected_non2xx', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'realm-setup-4xx',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        ...PERSONAS,
        { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (persona, req) =>
        persona === 'alice' && req.method === 'POST'
          ? {
              status: 422,
              headers: { 'content-type': 'application/json' },
              body: '{"error":"invalid"}',
            }
          : { status: 200, headers: { 'content-type': 'application/json' }, body: '{"items":[]}' },
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const c = kovo.mint('victimCanary')
        await kovo.setup(() => kovo.user('alice').fetch('/api/items', { method: 'POST', json: { note: c } }))
        await kovo.probe(() => kovo.user('bob').fetch('/api/items/1'))
      `,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'setup_rejected_non2xx', JSON.stringify(out))
    assert.match(String(out.hint), /HTTP 422/)
  })
})
