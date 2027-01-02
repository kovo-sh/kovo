/**
 * C48 W1 SDK ergonomics (Rung 1, < 5s, loopback only): the uniform three call forms of a request / `kovo.ws`,
 * structured mints that refuse primitive coercion, the `fsSentinel` record (`snapshot()`, `traversalFrom()`,
 * mint-time `sentinel_inside_web_root`), the `mathChallenge.challengeId` alias, the `SDK_MINT_SPECS`-driven mint kind
 * set, and the C-8 options of a browser session and a script page.
 *
 * Defensive QA verification only: benign fixture requests against a stub transport; no real target is reached.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, readdirSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { SDK_MINT_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  recordProveNote,
  type ProveScriptNote,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { normalizeProveWsCall } from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { realGrant } from './helpers/real-grant.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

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
  test('(persona, url, opts) / (persona, { url, ... }) / ({ persona, url, ... }) normalize identically', () => {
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
          /no role option: send the request inside kovo\.probe\(fn\), kovo\.control\(fn\) or kovo\.control\('<slot>', fn\)/.test(
            err.message,
          ),
      )
  })
})

describe('kovo.ws call forms', () => {
  test('(persona, url, opts) normalizes like (persona, { url, ...opts }) and ({ persona, url, ...opts })', () => {
    const opts = { protocol: 'graphql-transport-ws', timeoutMs: 500 }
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
      await kovo.user('alice').fetch('/api/x')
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
      await kovo.user('alice').fetch('/api/x', { json: { pair: recs.booleanPair } })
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
      await kovo.user('alice').fetch('/api/x')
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
        await kovo.user('alice').fetch('/api/x')
      `)
      const r = notes.get('r') ?? ''
      assert.match(r, /^sentinel_inside_web_root\|/, r)
      assert.ok(r.includes('could never prove an out-of-root access'), r)
    }
    const after = readdirSync(sentinelParent).filter(n => n.startsWith('kovo-fs-')).length
    assert.equal(after, before, 'a refused sentinel plants nothing')
  })
})

describe('browser session and page C-8 options', () => {
  const APP = 'http://127.0.0.1:9'
  /** The real grant binder over a browser that records each visit request it is handed. */
  function grantOver(t: TestContext, seen: BrowserVisitRequest[], runId: string) {
    const port = createBrowserPort({
      openBrowser: async () => ({
        browser: {
          openLivePage: unexpectedHandleLivePage,
          visitPage: async (req: BrowserVisitRequest) => {
            seen.push(req)
            return {
              ...QUIESCED_VISIT_OUTCOME,
              ...{ status: 200, finalUrl: `${APP}/app`, title: 't', domSnippet: '' },
              ...{ xhrRequests: [], consoleMessages: [], exchangeIds: [] },
            } as unknown as BrowserVisitResult
          },
        },
        close: async () => undefined,
      }),
    })
    const { grant } = realGrant(t, {
      runId,
      origins: [APP],
      personas: [
        { handle: 'alice', tenantRef: 't-a', authKind: 'bearer', secret: 'tokenOfAlice42' },
      ],
    })
    return bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
  }
  /** One explore script on the real prove host; every page it opened lands in `opened`. */
  async function pageRound(t: TestContext, script: string) {
    const opened: { dialogNonces: readonly string[]; viewport: unknown }[] = []
    const rendered = withRenderedLivePages(grantOver(t, [], randomUUID()))
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'prove-sdk-ergonomics-page',
      targetOrigin: APP,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      browserPort: {
        kind: 'bound',
        forRound: () => ({
          ...rendered,
          openLivePage: (persona, opts) => {
            opened.push({ dialogNonces: opts.dialogNonces(), viewport: opts.emulation.viewport })
            for (const what of ['commit', 'commit', 'patch']) opts.onHeldBack(`held back: ${what}`)
            return rendered.openLivePage(persona, opts)
          },
        }),
        crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
        crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
      },
    })
    return { out: await host.runExploreScript({ script }), opened }
  }

  test('session forwards attest / attestationNonce / timeoutMs exactly like visit', async t => {
    const seen: BrowserVisitRequest[] = []
    const runId = randomUUID()
    const runtime = grantOver(t, seen, runId)
    const base = { requestGuard: UNGUARDED_REQUESTS, signal: undefined }
    const attestationNonce = 'n0nce-'.padEnd(24, 'x')
    const armed = { ...base, attestationNonce, timeoutMs: 900 }
    await runtime.runSession('alice', `${APP}/app`, [{ kind: 'click', selector: '#go' }], armed)
    await runtime.visitPage('alice', `${APP}/app`, armed)
    await runtime.runSession('alice', `${APP}/app`, [{ kind: 'click', selector: '#go' }], base)
    const { actions, ...session } = seen[0]!
    assert.deepEqual(actions, [{ type: 'click', selector: '#go' }])
    assert.deepEqual(session, {
      ...{ runId, origin: APP, pathAndQuery: '/app', persona: 'alice' },
      ...{ attestationNonce, timeoutMs: 900, requestGuard: UNGUARDED_REQUESTS },
    })
    assert.deepEqual(seen[1], session)
    assert.deepEqual(seen[2], {
      ...{ runId, origin: APP, pathAndQuery: '/app', persona: 'alice' },
      ...{ requestGuard: UNGUARDED_REQUESTS, actions },
    })
  })

  test('a script page is armed with every minted browserExecNonce, no option needed', async t => {
    const { out, opened } = await pageRound(
      t,
      `
      await kovo.user('alice').newPage()
      kovo.mint('browserExecNonce')
      await kovo.user('alice').newPage({ viewport: { width: 390, height: 844 } })`,
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(
      opened.map(o => [o.dialogNonces.length, o.viewport]),
      [
        [0, null],
        [1, { width: 390, height: 844 }],
      ],
    )
    assert.ok(opened[1]!.dialogNonces[0]!.length >= 32, 'the page holds the minted plaintext')
    assert.ok(!JSON.stringify(out).includes(opened[1]!.dialogNonces[0]!))
  })

  test('a script reads once what its pages wanted to change and Kovo held back', async t => {
    const { out } = await pageRound(
      t,
      `await kovo.user('alice').newPage()
      await kovo.user('alice').newPage()
      console.log('done')`,
    )
    assert.deepEqual(out.consoleLines, [
      '[warn] held back: commit',
      '[warn] held back: patch',
      'done',
    ])
  })

  test('invalid options fail closed: a weak nonce or page option opens nothing', async t => {
    const seen: BrowserVisitRequest[] = []
    await assert.rejects(
      grantOver(t, seen, randomUUID()).runSession(
        'alice',
        `${APP}/app`,
        [{ kind: 'click', selector: '#go' }],
        {
          ...{ requestGuard: UNGUARDED_REQUESTS, signal: undefined },
          attestationNonce: 'short',
        },
      ),
      /attestationNonce/,
    )
    assert.equal(seen.length, 0)
    for (const [call, needle] of [
      ["newPage({ viewport: 'yes' })", 'viewport options must be an object'],
      ['newPage({ viewport: { width: 0, height: 9 } })', 'whole positive width and height'],
      ['newPage({ locale: 7 })', 'locale must be a string'],
      ["newPage({ attest: 'yes' })", "'attest' does not exist"],
    ] as const) {
      const { out, opened } = await pageRound(t, `await kovo.user('alice').${call}`)
      assert.equal(out.ok, false, call)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
      assert.ok(out.error?.message.includes(needle), out.error?.message)
      assert.deepEqual(opened, [], call)
    }
    for (const timeout of ['-1', "'x'", 'NaN']) {
      const { out } = await pageRound(
        t,
        `await (await kovo.user('alice').newPage()).goto('/app', { timeout: ${timeout} })`,
      )
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', timeout)
      assert.ok(out.error?.message.includes('timeout must be a finite number >= 0'), timeout)
    }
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
