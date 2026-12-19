/**
 * C48 W1 SDK ergonomics (Rung 1, < 5s, loopback only): the uniform three call forms of `kovo.<verb>` / `kovo.ws`,
 * structured mints that refuse primitive coercion, the `fsSentinel` record (`snapshot()`, `traversalFrom()`,
 * mint-time `sentinel_inside_web_root`), the `mathChallenge.challengeId` alias, the `SDK_MINT_SPECS`-driven mint kind
 * set, `kovo.browser.session` C-8 options, and the pinned `res.text` (property) vs `res.json()` (method) contract.
 *
 * Defensive QA verification only: benign fixture requests against a stub transport; no real target is reached.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import type {
  RuntimeBrowserStep,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { SDK_MINT_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  createProveBrowserApi,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { frameProveHttpResponse } from '../src/server/verify/coding-prove/prove-response-helpers.ts'
import {
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  recordProveNote,
  type ProveScriptNote,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { normalizeProveWsCall } from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

interface SentRequest {
  readonly persona: string | null
  readonly method: string
  readonly url: string
  readonly body: string | undefined
  readonly headers: Readonly<Record<string, string>>
}

/** One proof round over a stub transport; `notes` parses the round-1 `console.log(label, detail)` lines. */
async function runRound(script: string, body = '{}') {
  const sent: SentRequest[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'prove-sdk-ergonomics-v2',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      sent.push({
        persona,
        method: req.method ?? 'GET',
        url: req.url,
        body: req.body,
        headers: { ...req.headers },
      })
      return { status: 200, headers: { 'content-type': 'application/json' }, body }
    },
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', script })
  const notes = new Map<string, string>(Object.entries(consoleNotesOf(out)))
  return { out, sent, notes }
}

const misuse =
  (needle: string, reasonCode = 'sandbox_api_misuse') =>
  (err: unknown) =>
    err instanceof ProveSandboxApiMisuseError &&
    err.reasonCode === reasonCode &&
    err.message.includes(needle)

describe('uniform HTTP verb call forms', () => {
  test('kovo.http(persona, url, opts) / (persona, { url, ... }) / ({ persona, url, ... }) normalize identically', () => {
    const calls: unknown[][] = [
      ['alice', '/api/x', { method: 'POST', json: { a: 1 }, csrf: 'omit' }],
      ['alice', { method: 'POST', url: '/api/x', json: { a: 1 }, csrf: 'omit' }],
      [{ method: 'POST', persona: 'alice', url: '/api/x', json: { a: 1 }, csrf: 'omit' }],
    ]
    const normalized = calls.map(a => normalizeProveHttpCall(...a))
    assert.equal(normalized.length, 3)
    for (const n of normalized) assert.deepEqual(n, normalized[0])
    assert.equal(normalized[0]!.req.method, 'POST')
    assert.equal(normalized[0]!.req.csrf, 'omit')
  })

  test('a script role option fails closed and names the slot primitives (no silent tag)', () => {
    for (const call of [
      ['alice', '/api/x', { role: 'probe' }],
      ['alice', { url: '/api/x', role: 'control' }],
      [{ persona: 'alice', url: '/api/x', role: 'afterRead' }],
    ] as unknown[][])
      assert.throws(
        () => normalizeProveHttpCall(...call),
        (err: unknown) =>
          err instanceof ProveSandboxApiMisuseError &&
          /no role option: slots are kovo\.diff arms or kovo\.bind/.test(err.message),
      )
  })

  test('all three forms put the same request on the wire through a real round', async () => {
    const { sent } = await runRound(`
      await kovo.http('alice', '/api/items', { method: 'POST', json: { n: 1 } })
      await kovo.http('alice', { method: 'POST', url: '/api/items', json: { n: 1 } })
      await kovo.http({ method: 'POST', persona: 'alice', url: '/api/items', json: { n: 1 } })
    `)
    assert.equal(sent.length, 3)
    for (const s of sent) {
      assert.equal(s.method, 'POST')
      assert.equal(new URL(s.url).pathname, '/api/items')
      assert.equal(s.body, '{"n":1}')
    }
  })
})

describe('res.text (property) vs res.json() (method)', () => {
  const view = (body: string, contentType = 'application/json') =>
    frameProveHttpResponse(
      { status: 200, responseHeaders: { 'content-type': contentType }, exchangeId: 'x1' },
      body,
      t => t,
    )

  test('text is the raw body string; json() decodes objects, arrays and JSON strings', () => {
    const r = view('{"a":1}')
    assert.equal(typeof r.text, 'string')
    assert.equal(r.text, '{"a":1}')
    assert.equal(r.text, r.body)
    assert.deepEqual(r.json(), { a: 1 })
    assert.deepEqual(view('[1,2]').json(), [1, 2])
    assert.equal(view('"s"').json(), 's')
  })

  test('bare scalars, an empty body and malformed JSON are not structured: json() is undefined, text is exact', () => {
    for (const body of ['false', '0', 'null', '', '   ', '{"a":', 'not json']) {
      const r = view(body)
      assert.equal(r.json(), undefined, `json() of ${JSON.stringify(body)}`)
      assert.equal(r.text, body, `text of ${JSON.stringify(body)}`)
    }
  })
})

describe('kovo.ws call forms', () => {
  test('(persona, url, opts) normalizes like (persona, { url, ...opts }) and ({ persona, url, ...opts })', () => {
    const opts = { protocol: 'graphql-transport-ws', role: 'probe', timeoutMs: 500 }
    const a = normalizeProveWsCall('alice', '/ws', opts)
    assert.deepEqual(a, normalizeProveWsCall('alice', { url: '/ws', ...opts }))
    assert.deepEqual(a, normalizeProveWsCall({ persona: 'alice', url: '/ws', ...opts }))
    assert.equal(a.url, '/ws')
    assert.equal(a.persona, 'alice')
  })

  test('the 3-arg form fails closed on conflicts, a non-object 3rd argument and a 4th argument', () => {
    assert.throws(
      () => normalizeProveWsCall('alice', '/ws', { url: '/other' }),
      misuse('url given twice'),
    )
    assert.throws(
      () => normalizeProveWsCall('alice', '/ws', { persona: 'bob' }),
      misuse('persona given twice'),
    )
    assert.throws(() => normalizeProveWsCall('alice', '/ws', 'x'), misuse('3 arguments must be'))
    assert.throws(() => normalizeProveWsCall('alice', '/ws', {}, {}), misuse('at most 3 arguments'))
    assert.throws(
      () => normalizeProveWsCall('alice', '/ws', { bogus: 1 }),
      misuse('unknown option key(s): bogus'),
    )
  })
})

describe('structured mints', () => {
  test('the admitted kind set is exactly SDK_MINT_SPECS', async () => {
    const { notes } = await runRound(`
      const probeKind = ['__unknown', 'kind__'].join('_')
      try { kovo.mint(probeKind) } catch (e) { console.log('kinds', /one of: \\[([^\\]]*)\\]/.exec(e.message)[1]) }
      await kovo.http('alice', { url: '/api/x' })
    `)
    assert.deepEqual(notes.get('kinds')?.split(', ').sort(), Object.keys(SDK_MINT_SPECS).sort())
  })

  test('every record mint throws a named misuse on primitive coercion; JSON / keys are unaffected', async () => {
    const webRoot = join(realpathSync(tmpdir()), '..', 'kovo-sdk-ergonomics-not-served')
    const { notes, sent } = await runRound(`
      const recs = {
        mathChallenge: kovo.mint('mathChallenge'),
        booleanPair: kovo.mint('booleanPair', { baseValue: '42' }),
        booleanOperands: kovo.mint('booleanOperands'),
        fsSentinel: kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(resolve(webRoot))} }),
      }
      for (const [kind, rec] of Object.entries(recs)) {
        try { console.log(kind, 'coerced:' + rec) } catch (e) { console.log(kind, e.reasonCode + '|' + e.message) }
        try { console.log(kind + '.tpl', \`\${rec}\`) } catch (e) { console.log(kind + '.tpl', e.reasonCode) }
        console.log(kind + '.keys', Object.keys(rec).join(','))
      }
      console.log('mc.alias', String(recs.mathChallenge.challengeId === recs.mathChallenge.id))
      await kovo.http('alice', { url: '/api/x', json: { pair: recs.booleanPair } })
    `)
    for (const kind of ['mathChallenge', 'booleanPair', 'booleanOperands', 'fsSentinel']) {
      const detail = notes.get(kind) ?? ''
      assert.match(detail, /^sandbox_api_misuse\|/, `${kind}: ${detail}`)
      assert.ok(detail.includes(`kovo.mint("${kind}") returned a record`), detail)
      assert.ok(detail.includes('send one of its properties'), detail)
      assert.equal(notes.get(`${kind}.tpl`), 'sandbox_api_misuse')
    }
    assert.equal(notes.get('mathChallenge.keys'), 'id,challengeId,expr,benign')
    assert.equal(notes.get('fsSentinel.keys'), 'path,dir,nonce,snapshot,traversalFrom')
    assert.equal(notes.get('mc.alias'), 'true')
    const wire = JSON.parse(sent[0]!.body ?? '{}') as { pair: Record<string, string> }
    assert.deepEqual(Object.keys(wire.pair), ['challengeId', 'base', 'trueArm', 'falseArm'])
  })

  test('fsSentinel: snapshot() attests its own drop dir; traversalFrom(baseDir) resolves to the secret path', async () => {
    const webRoot = resolve(realpathSync(tmpdir()), '..', 'kovo-sdk-ergonomics-not-served')
    const base = '/srv/app/public/uploads'
    const { notes } = await runRound(`
      const s = kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(webRoot)} })
      console.log('path', s.path)
      console.log('dir', s.dir)
      console.log('trav', s.traversalFrom(${JSON.stringify(base)}))
      const a = s.snapshot()
      const b = kovo.mint('fsSnapshot')
      console.log('snaps', [a.entries, b.entries, b.seq > a.seq].join(','))
      try { s.traversalFrom('relative/dir') } catch (e) { console.log('travErr', e.reasonCode) }
      await kovo.http('alice', { url: '/api/x' })
    `)
    const path = notes.get('path')!
    assert.ok(path.startsWith(realpathSync(tmpdir())), path)
    assert.equal(dirname(path), dirname(notes.get('dir')!))
    assert.equal(resolve(base, notes.get('trav')!), path)
    assert.ok(notes.get('trav')!.startsWith('../'))
    assert.equal(notes.get('snaps'), '0,0,true')
    assert.equal(notes.get('travErr'), 'sandbox_api_misuse')
    assert.equal(existsSync(path), false, 'the planted sentinel tree is removed at round close')
  })

  test('fsSentinel fails AT MINT TIME when webRoot contains the host sentinel directory', async () => {
    const sentinelParent = realpathSync(tmpdir())
    const before = readdirSync(sentinelParent).filter(n => n.startsWith('kovo-fs-')).length
    for (const webRoot of ['/', sentinelParent]) {
      const { notes } = await runRound(`
        try { kovo.mint('fsSentinel', { webRoot: ${JSON.stringify(webRoot)} }); console.log('r', 'planted') }
        catch (e) { console.log('r', e.reasonCode + '|' + e.message) }
        await kovo.http('alice', { url: '/api/x' })
      `)
      const r = notes.get('r') ?? ''
      assert.match(r, /^sentinel_inside_web_root\|/, r)
      assert.ok(r.includes('could never prove an out-of-root access'), r)
    }
    const after = readdirSync(sentinelParent).filter(n => n.startsWith('kovo-fs-')).length
    assert.equal(after, before, 'a refused sentinel plants nothing')
  })
})

describe('kovo.browser.session C-8 options', () => {
  function fakePort(seen: Record<string, unknown>[]): ProveBrowserPort {
    const result: RuntimeBrowserVisitResult = {
      status: 200,
      finalUrl: 'http://127.0.0.1:9/app',
      title: 't',
      domText: '',
      domHtml: '',
      domHtmlTruncated: false,
      exchangesOmitted: 0,
      exchanges: [],
      console: [],
      steps: [],
      c8Attested: true,
      c8Attestation: null,
    }
    const capture = async (_p: string, _u: string, ...rest: unknown[]) => {
      seen.push({ ...(rest.at(-1) as Record<string, unknown>) })
      return result
    }
    return { visitPage: capture, runSession: capture } as unknown as ProveBrowserPort
  }
  const api = (seen: Record<string, unknown>[]) =>
    createProveBrowserApi({
      browserPort: fakePort(seen),
      emitCounter: () => undefined,
      onCapturedExchange: () => undefined,
      allowedOrigins: ['http://127.0.0.1:9'],
      personas: ['alice'],
      custody: testBrowserCustody(),
    })
  const steps: RuntimeBrowserStep[] = [{ kind: 'click', selector: '#go' }]

  test('session forwards attest / attestationNonce / timeoutMs exactly like visit', async () => {
    const seen: Record<string, unknown>[] = []
    const nonce = 'n0nce-'.padEnd(24, 'x')
    await api(seen).session('alice', '/app', steps, { attestationNonce: nonce, timeoutMs: 900 })
    await api(seen).visit('alice', '/app', { attestationNonce: nonce, timeoutMs: 900 })
    await api(seen).session('alice', '/app', steps)
    const requestGuard = UNGUARDED_REQUESTS
    assert.deepEqual(seen[0], {
      attest: true,
      attestationNonce: nonce,
      timeoutMs: 900,
      requestGuard,
    })
    assert.deepEqual(seen[1], seen[0])
    assert.deepEqual(seen[2], { requestGuard })
  })

  test('invalid session options fail closed before any lease opens', async () => {
    const seen: Record<string, unknown>[] = []
    await assert.rejects(
      api(seen).session('alice', '/app', steps, { attestationNonce: 'short' }),
      misuse('attestationNonce'),
    )
    await assert.rejects(
      api(seen).session('alice', '/app', steps, { timeoutMs: 0 }),
      misuse('timeoutMs must be > 0'),
    )
    await assert.rejects(
      api(seen).session('alice', '/app', steps, { attest: 'yes' } as never),
      misuse('attest must be a boolean'),
    )
    assert.equal(seen.length, 0)
  })
})

test('host note detail uses the same value projection as console.* (errors, cycles, bigint)', () => {
  const notes = new Map<string, ProveScriptNote>()
  const cyclic: Record<string, unknown> = { a: 1 }
  cyclic['self'] = cyclic
  recordProveNote(notes, 'err', new TypeError('boom'))
  recordProveNote(notes, 'cyc', cyclic)
  recordProveNote(notes, 'big', 7n)
  recordProveNote(notes, 'bare')
  assert.deepEqual(
    [...notes.values()],
    [
      { label: 'err', detail: 'TypeError: boom' },
      { label: 'cyc', detail: '{"a":1,"self":"[circular]"}' },
      { label: 'big', detail: '7n' },
      { label: 'bare' },
    ],
  )
})
