/**
 * S0 realm purity + fetch-shaped `kovo.http` for the coding-prove sandbox:
 *   1. every host value reachable from a proof script (intrinsics, `kovo.*` functions, responses, caught host errors,
 *      `URL` / `TextEncoder` shims, deferred thenables) resolves `.constructor.constructor` to the sandbox realm's
 *      `Function`, which `codeGeneration.strings: false` disables -- no path back to host `process`;
 *   2. host classification still sees through realm error mirrors (`sandbox_api_misuse`, transport reason codes);
 *   3. `kovo.http(persona, url, init)` is fetch-shaped: method + body carriers are honored (never a silent GET),
 *      `query` / `form` / `URLSearchParams` / `Uint8Array` / `cookies` shape the wire request, and misuse
 *      (conflicting carriers, unknown keys, 4+ args, `fetch`) is `ProveSandboxApiMisuseError`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createContext, Script } from 'node:vm'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  buildProveSandboxGlobals,
  normalizeProveHttpCall,
  PROVE_SANDBOX_CONTEXT_OPTIONS,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const PERSONAS = [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }] as const
const ESCAPE_FLAG = '__kovoRealmEscape'
/** Falsifier body: succeeds only in a realm that allows string code generation (i.e. the host). */
const ESCAPE_BODY = `return (globalThis.${ESCAPE_FLAG} = typeof process)`

interface SentRequest {
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | undefined
}

function hostWith(sent: SentRequest[], runId = 'realm') {
  return createCodingProveHost({
    runId,
    targetOrigin: 'http://127.0.0.1:9',
    personas: [...PERSONAS],
    send: async (_persona, req) => {
      sent.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        body: req.body,
      })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"items":[1]}' }
    },
  })
}

function header(req: SentRequest, name: string): string | undefined {
  const key = Object.keys(req.headers).find(k => k.toLowerCase() === name)
  return key === undefined ? undefined : req.headers[key]
}

function notesOf(hint: string | undefined): Record<string, string> {
  const raw = /script notes: (.*?)(?: \| |$)/.exec(hint ?? '')?.[1] ?? ''
  return Object.fromEntries(
    raw
      .split('; ')
      .filter(Boolean)
      .map(pair => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)]),
  )
}

describe('S0 sandbox realm purity', () => {
  const fakeKovo = Object.freeze({
    round: 1,
    args: Object.freeze({ nested: Object.freeze({ list: Object.freeze([1, 2]) }) }),
    http: async () =>
      Object.freeze({ status: 200, headers: Object.freeze({}), json: () => ({ a: [1] }) }),
    fail: () => {
      throw new ProveSandboxApiMisuseError('kovo.fail: always', 'kovo.fail()')
    },
    defer: (fn: unknown) => {
      deferred.push(fn as () => unknown)
    },
  })
  const deferred: (() => unknown)[] = []

  function realm() {
    const sandbox = buildProveSandboxGlobals(fakeKovo, Object.freeze({ log: () => undefined }))
    // The host re-contextifies with the same strict options; an already-contextified sandbox is returned as-is.
    return createContext(sandbox, PROVE_SANDBOX_CONTEXT_OPTIONS)
  }

  const VECTORS: Record<string, string> = {
    'Object.constructor': `Object.constructor('${ESCAPE_BODY}')()`,
    '({}).constructor.constructor': `({}).constructor.constructor('${ESCAPE_BODY}')()`,
    'kovo.http.constructor': `kovo.http.constructor('${ESCAPE_BODY}')()`,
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
        const res = await kovo.http('alice', '/x')
        for (const v of [res, res.json(), res.json().a, kovo.http('alice', '/x')]) {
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
      `kovo.defer(() => ({ then(r) { r.constructor.constructor('${ESCAPE_BODY}')() } }))`,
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
    assert.match(fetchOut.hint ?? '', /kovo\.http\(persona, url/)
    const escape = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const res = await kovo.http('alice', '/api/x')
        for (const [k, v] of Object.entries({ res, http: kovo.http, mint: kovo.mint, round: Object })) {
          try { v.constructor.constructor('${ESCAPE_BODY}')(); kovo.note(k, 'escaped') } catch { kovo.note(k, 'blocked') }
        }
        try { await kovo.http('alice', 'http://203.0.113.9/off') } catch (e) {
          try { e.constructor.constructor('${ESCAPE_BODY}')(); kovo.note('err', 'escaped') } catch { kovo.note('err', e.reasonCode) }
        }
      `,
    })
    assert.deepEqual(notesOf(escape.hint), {
      res: 'blocked',
      http: 'blocked',
      mint: 'blocked',
      round: 'blocked',
      err: 'off_scope_origin',
    })
    assert.equal((globalThis as Record<string, unknown>)[ESCAPE_FLAG], undefined)
  })
})

describe('fetch-shaped kovo.http', () => {
  it('3-arg (persona, url, init) sends POST with a JSON body (never a silent GET)', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent)
    await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `await kovo.http('alice', '/api/items', { method: 'POST', json: { a: 1 } })`,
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
        await kovo.http('alice', '/f1', { method: 'POST', form: { a: 1, b: 'x y' } })
        await kovo.http('alice', '/f2', { method: 'POST', body: new URLSearchParams({ c: '3' }) })
        await kovo.http('alice', '/b', { method: 'PUT', body: new TextEncoder().encode('raw') })
        await kovo.get('alice', '/q?z=0', { query: { ids: [1, 2], s: new URLSearchParams('k=v').get('k') }, cookies: { sid: 'abc' } })
        await kovo.http('alice', '/q2', { query: new URL('http://x/?w=9').searchParams })
      `,
    })
    const [f1, f2, b, q, q2] = sent
    assert.equal(f1!.body, 'a=1&b=x+y')
    assert.equal(header(f1!, 'content-type'), 'application/x-www-form-urlencoded')
    assert.equal(f2!.body, 'c=3')
    assert.equal(header(f2!, 'content-type'), 'application/x-www-form-urlencoded')
    assert.equal(b!.method, 'PUT')
    assert.equal(b!.body, 'raw')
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
    assert.equal(bytes.req.body, 'hi')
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
  for (const [name, args] of Object.entries(MISUSE)) {
    it(`rejects ${name} as sandbox_api_misuse`, () => {
      assert.throws(
        () => normalizeProveHttpCall(...args),
        (err: unknown) =>
          err instanceof ProveSandboxApiMisuseError && err.reasonCode === 'sandbox_api_misuse',
      )
    })
  }

  it('in-script misuse stays catchable and classified', async () => {
    const sent: SentRequest[] = []
    const host = hostWith(sent)
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        for (const [k, call] of Object.entries({
          conflict: () => kovo.http('alice', '/x', { json: {}, body: 'b' }),
          unknown: () => kovo.http('alice', '/x', { bogus: 1 }),
          fetch: () => fetch('/x'),
        })) {
          try { await call(); kovo.note(k, 'sent') } catch (e) { kovo.note(k, e.name + ':' + e.reasonCode) }
        }
      `,
    })
    assert.deepEqual(notesOf(out.hint), {
      conflict: 'ProveSandboxApiMisuseError:sandbox_api_misuse',
      unknown: 'ProveSandboxApiMisuseError:sandbox_api_misuse',
      fetch: 'ProveSandboxApiMisuseError:sandbox_api_misuse',
    })
    assert.equal(sent.length, 0)
  })
})
