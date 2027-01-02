/**
 * Cross-site pages carry the persona's session as the target left it: a cookie the target rotated or cleared on a
 * brokered hop reaches the Chromium seed and the attested session cookies with its current value, never the vault's
 * stale one. Real loopback target, real `RequestBroker`; the one page test drives real Chromium.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  CANONICAL_LOGIN,
  roundSessionBrokerHandle,
} from '../src/server/broker-session-isolation.ts'
import {
  crossSiteSeedCookies,
  openCrossSiteLiveOrigin,
  runCrossSiteRead,
} from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { attestedCrossSiteCookies } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import { crossSiteCookieHmac } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import {
  overlaidPersonaCookies,
  parseSetCookieHeaderEntries,
} from '../src/server/boundary/transport/broker-jar-cookies.ts'
import type { JarKeyScope } from '../src/server/boundary/transport/broker.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { roundCookieSourceOf } from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'owner'
const ROUND = roundSessionBrokerHandle('r1:1')
const KEY = Buffer.alloc(32, 7)
const VAULT = 'vault_session_0123456789abcdef'
const ROTATED = 'rotated_session_fedcba9876543210'
const ATTRS = 'Path=/; HttpOnly; Secure; SameSite=None'

const cleanups: Array<() => Promise<void>> = []
after(async () => {
  for (const close of cleanups.reverse()) await close()
})

/** A target answering `/hop?<Set-Cookie line>`; it keeps the `Cookie` header of every request. */
async function harness(
  vault: readonly Partial<PersonaCookieRecord>[] = [{ name: 'sid', value: VAULT }],
) {
  const wire: string[] = []
  const server = http.createServer((req, res) => {
    wire.push(req.headers.cookie ?? '')
    const lines = new URL(req.url ?? '/', 'http://x').searchParams.getAll('c')
    res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': lines }).end('{}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const cookies = vault.map(c => ({
    ...{ name: '', value: '', domain: '127.0.0.1', path: '/', httpOnly: true, secure: true },
    ...{ sameSite: 'None' as const, issuedSameSite: 'None' as const },
    ...c,
  }))
  cleanups.push(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const t: Parameters<typeof realGrant>[0] = {
    after: fn => void cleanups.push(async () => void (await (fn as () => unknown)())),
  }
  const { grant, broker, run, assignmentId, signInAgain } = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 1000 },
    personas: [{ handle: PERSONA, authKind: 'login', signedIn: { cookies } }],
  })
  const scope = { persona: PERSONA, runId: run.id, assignmentId, session: ROUND }
  /** One brokered hop whose response carries `lines`. */
  const hop = async (lines: readonly string[], on: JarKeyScope = scope) => {
    const query = new URLSearchParams(lines.map(line => ['c', line]))
    const { status } = await broker.executeHttp(
      {
        ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
        ...{ origin, method: 'GET', pathAndQuery: `/hop?${query}`, ...on },
      } as Parameters<typeof broker.executeHttp>[0],
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(status, 200)
  }
  const target = new URL(origin)
  const effective = (on: JarKeyScope = scope) => broker.effectiveCrossSiteCookies(on, target, grant)
  const pairs = (on?: JarKeyScope) => effective(on).map(c => `${c.name}=${c.value}`)
  const roundSource = { kind: 'round_jar', session: ROUND, assignmentId } as const
  /** The persona signs in anew, and its `sid` is `value` then. */
  const signsInAgain = (value: string) =>
    signInAgain(PERSONA, { cookies: cookies.map(c => (c.name === 'sid' ? { ...c, value } : c)) })
  return {
    ...{ broker, grant, origin, target, wire, scope, hop, effective, pairs, roundSource },
    signsInAgain,
  }
}

type Launcher = NonNullable<Parameters<typeof openCrossSiteLiveOrigin>[3]>

const liveOrigin = (h: Awaited<ReturnType<typeof harness>>, launcher?: Launcher) =>
  openCrossSiteLiveOrigin(
    {
      ...{ targetOrigin: h.origin, universe: CANONICAL_LOGIN, upstreams: new Map() },
      cookieSource: h.roundSource,
      custody: { kind: 'guarded', admit: async () => undefined },
      signal: AbortSignal.timeout(30_000),
    },
    h.grant,
    h.broker,
    launcher,
  )

describe('effective cross-site cookies', () => {
  test('a rotation and a clear reach the seeds and the attested cookies; the rest of the vault stays', async () => {
    const h = await harness([
      { name: 'sid', value: VAULT },
      { name: 'gone', value: 'cleared_by_the_target' },
      { name: 'theme', value: 'dark', httpOnly: false, issuedSameSite: 'Lax', sameSite: 'Lax' },
      { name: 'remember', value: 'untouched_http_only' },
    ])
    const vault = ['sid=' + VAULT, 'gone=cleared_by_the_target', 'theme=dark']
    assert.deepEqual(h.pairs(), [...vault, 'remember=untouched_http_only'])
    await h.hop([`sid=${ROTATED}; ${ATTRS}`, `gone=; Max-Age=0; ${ATTRS}`])

    const expected = { sid: ROTATED, theme: 'dark', remember: 'untouched_http_only' }
    const cookies = h.effective()
    assert.deepEqual(Object.fromEntries(cookies.map(c => [c.name, c.value])), expected)
    const { seeds, dropped } = crossSiteSeedCookies(cookies, h.target)
    assert.deepEqual(dropped, [])
    assert.deepEqual(Object.fromEntries(seeds.map(c => [c.name, c.value])), expected)
    assert.deepEqual(Object.fromEntries(seeds.map(c => [c.name, c.httpOnly])), {
      ...{ sid: true, theme: false, remember: true },
    })
    const hmacs = Object.entries(expected).map(([n, v]) => [n, crossSiteCookieHmac(KEY, v)])
    assert.deepEqual(
      Object.fromEntries(attestedCrossSiteCookies(cookies, KEY).map(c => [c.name, c.valueHmac])),
      Object.fromEntries(hmacs),
    )
    // What the persona's next brokered hop sends is what its cross-site page holds.
    await h.hop([])
    assert.ok(h.wire.at(-1)?.includes(`sid=${ROTATED}`))
  })

  test('a round that sent nothing yet reads the baseline jar it would clone; a sibling round stays out', async () => {
    const h = await harness()
    const baseline = { persona: PERSONA, runId: h.scope.runId }
    await h.hop([`sid=${ROTATED}; ${ATTRS}`], baseline)
    assert.deepEqual(h.pairs(), [`sid=${ROTATED}`])
    await h.hop([`sid=sibling_round_value_0123456789; ${ATTRS}`], {
      ...h.scope,
      session: roundSessionBrokerHandle('r2:1'),
    })
    assert.deepEqual(h.pairs(), [`sid=${ROTATED}`])
    assert.deepEqual(h.pairs(baseline), [`sid=${ROTATED}`])
    assert.equal(h.broker.releaseRoundSessionJar(h.scope.runId, ROUND), 0, 'reading mints no jar')
  })

  test('a fork no hop entered yet reads the live jar it would clone, on the fork dial of its page', async () => {
    const h = await harness()
    await h.hop([`sid=${ROTATED}; ${ATTRS}`])
    const forkDial = { forkId: 'fork-1' } as NonNullable<JarKeyScope['forkDial']>
    assert.deepEqual(h.pairs({ ...h.scope, forkDial }), [`sid=${ROTATED}`])
  })

  test('a vault refreshed after the rotation wins, as on a brokered hop', async () => {
    const h = await harness()
    await h.hop([`sid=${ROTATED}; ${ATTRS}`])
    h.signsInAgain('fresh_login_value_0123456789')
    assert.deepEqual(h.pairs(), ['sid=fresh_login_value_0123456789'])
  })

  test('a cookie cleared on the login before hides nothing of a new one; cleared again, it is gone', async () => {
    const h = await harness()
    const clear = [`sid=; Max-Age=0; ${ATTRS}`]
    await h.hop(clear)
    assert.deepEqual(h.pairs(), [])
    h.signsInAgain('fresh_login_value_0123456789')
    assert.deepEqual(h.pairs(), ['sid=fresh_login_value_0123456789'])
    await h.hop(clear)
    assert.deepEqual(h.pairs(), [])
  })

  test('a rotation at a narrower path keeps the vault cookie of the wider one', async () => {
    const h = await harness()
    await h.hop([`sid=${ROTATED}; Path=/api; HttpOnly; Secure; SameSite=None`])
    assert.deepEqual(
      h.effective().map(c => [c.path, c.value]),
      [
        ['/', VAULT],
        ['/api', ROTATED],
      ],
    )
  })

  test('a clear of a CHIPS cookie keeps its unpartitioned twin', async () => {
    const h = await harness([
      { name: 'sid', value: VAULT },
      { name: 'sid', value: 'chips_value_0123456789', partitioned: true },
    ])
    await h.hop([`sid=; Max-Age=0; ${ATTRS}; Partitioned`])
    assert.deepEqual(h.pairs(), [`sid=${VAULT}`])
  })

  const plain = { name: 'sid', value: VAULT }
  const chips = { name: 'sid', value: 'chips_value_0123456789', partitioned: true }
  for (const vault of [
    [plain, chips],
    [chips, plain],
  ])
    for (const written of [plain, chips]) {
      const [first] = vault
      const label = (c: typeof plain) => (c === chips ? 'CHIPS' : 'unpartitioned')
      test(`a rotation of the ${label(written)} cookie keeps its twin (${label(first!)} first)`, async () => {
        const h = await harness(vault)
        await h.hop([`sid=${ROTATED}; ${ATTRS}${written === chips ? '; Partitioned' : ''}`])
        const { seeds, dropped } = crossSiteSeedCookies(h.effective(), h.target)
        assert.deepEqual(dropped, [])
        const seeded = seeds.map(c => [c.partitionKey === undefined ? 'plain' : 'chips', c.value])
        assert.equal(seeded.length, 2, 'the stale value of the rotated cookie is gone')
        assert.deepEqual(Object.fromEntries(seeded), {
          plain: written === plain ? ROTATED : plain.value,
          chips: written === chips ? ROTATED : chips.value,
        })
      })
    }

  test('a CHIPS rotation replaces a request-pair cookie, whose partition was never observed', async () => {
    const h = await harness([{ ...plain, sameSite: undefined, issuedSameSite: undefined }])
    await h.hop([`sid=${ROTATED}; ${ATTRS}; Partitioned`])
    assert.deepEqual(h.pairs(), [`sid=${ROTATED}`])
  })
})

test('a rotation of a host-only cookie keeps its `Domain` twin', () => {
  const target = new URL('https://app.example.com')
  const cookies = ['app.example.com', '.example.com'].map(domain => ({
    ...{ name: 'sid', value: `vault_${domain}`, domain, path: '/', secure: true },
    sameSite: 'None' as const,
  }))
  const persona = { authKind: 'login', session: { bundle: { cookies } } }
  const [write] = parseSetCookieHeaderEntries(
    { 'set-cookie': [`sid=${ROTATED}; ${ATTRS}`] },
    target,
  )
  assert.ok(write)
  const vaultWrite = { kind: 'renewed', vaultValue: 'vault_app.example.com' } as const
  const entry = { ...write.entry, vaultWrite }
  const held = overlaidPersonaCookies(
    persona as unknown as Parameters<typeof overlaidPersonaCookies>[0],
    { cookies: new Map([[entry.key, entry]]), cleared: new Map(), vaultRefreshedAt: 0 },
    target,
  )
  assert.deepEqual(
    held.map(c => [c.scope.kind, c.value]),
    [
      ['domain', 'vault_.example.com'],
      ['host_only', ROTATED],
    ],
  )
})

describe('cross-site pages fail closed without a cookie', () => {
  const read = (h: Awaited<ReturnType<typeof harness>>, persona: string) =>
    runCrossSiteRead(
      {
        ...{ persona, canaryOrigin: 'https://kovo-cors-0.invalid', from: 'canary', method: 'GET' },
        ...{ targetUrl: `${h.origin}/`, universe: CANONICAL_LOGIN, cookieSource: h.roundSource },
        signal: AbortSignal.timeout(5_000),
      },
      h.grant,
      h.broker,
      async () => assert.fail('no browser is launched'),
    )
  const none = { kind: 'unavailable', reason: 'cors_probe_persona_no_browser_cookies' }

  test('a persona the target signed out, or the grant does not hold, opens nothing', async () => {
    const h = await harness()
    await h.hop([`sid=; Max-Age=0; ${ATTRS}`])
    assert.deepEqual(h.pairs(), [])
    assert.deepEqual(await read(h, PERSONA), none)
    assert.deepEqual(await read(h, 'ghost'), none)
    const opened = await liveOrigin(h, async () => ({
      newContext: async () => assert.fail('no context is opened'),
      close: async () => undefined,
    }))
    assert.ok(opened.kind === 'open')
    const page = (persona: string) =>
      opened.newPage(persona, AbortSignal.timeout(5_000), { kind: 'unarmed' })
    await assert.rejects(page(PERSONA), /cross_site_no_seedable_cookies/)
    await assert.rejects(page('ghost'), /cross_site_persona_not_in_grant/)
    await opened.close()
  })
})

test('a round names its own jar; without broker custody it reads the baseline', () => {
  const state = { session: 'r1:1', caller: RUN_SESSION_CALLER }
  const bound = { kind: 'bound', assignmentOf: () => 'a1' }
  const sourceOf = (originQuiesce: unknown) =>
    roundCookieSourceOf({ originQuiesce } as Parameters<typeof roundCookieSourceOf>[0], state)
  assert.deepEqual(sourceOf(bound), { kind: 'round_jar', session: ROUND, assignmentId: 'a1' })
  assert.deepEqual(sourceOf({ kind: 'unavailable', reason: 'none' }), { kind: 'persona_baseline' })
})

describe('real Chromium', () => {
  let gap: string | null = null
  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
      await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  test('a page opened after a rotation sends the rotated cookie its attestation names', async t => {
    if (gap !== null) return t.skip(gap)
    const h = await harness()
    const opened = await liveOrigin(h)
    assert.ok(opened.kind === 'open')
    try {
      const html = `<script>fetch('${h.origin}/hop', { mode: 'no-cors', credentials: 'include' })
        .finally(() => { location.hash = 'done' })</script>`
      const headerEntries: [string, string][] = [['content-type', 'text/html']]
      opened.setRoutes(new Map([['/', { status: 200, headerEntries, body: html }]]))
      for (const value of [VAULT, ROTATED]) {
        if (value === ROTATED) await h.hop([`sid=${ROTATED}; ${ATTRS}`])
        const signal = AbortSignal.timeout(30_000)
        const session = await opened.newPage(PERSONA, signal, { kind: 'unarmed' })
        await session.page.goto(opened.origin)
        await session.page.waitForURL(u => u.hash === '#done')
        await session.drain(signal)
        assert.equal(h.wire.at(-1), `sid=${value}`)
        const sent = session
          .wireLog()
          .exchanges.map(e => e.exchange.attachedCookies)
          .flatMap(c => (c.kind === 'lossless' ? c.cookies : []))
        assert.equal(sent.length, 1)
        assert.deepEqual(
          sent.map(c => c.valueHmac),
          session.sessionCookies.map(c => c.valueHmac),
        )
        await session.close()
      }
    } finally {
      await opened.close()
    }
  })
})
