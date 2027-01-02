/**
 * Host-brokered Chromium `BrowserCrossOriginReadWitness` for the untouched `header_contract` `cors_credentialed_read`
 * kernel rule. Loopback targets record the credentialed variant + anonymous control exactly as the prove host seals them;
 * the persona-scoped reader seeds the persona's issued cookie into a real sandboxed Chromium on the host-minted canary
 * origin, and the kernel (never the producer) decides:
 *   - vulnerable twin (reflected Origin + ACAC true, `SameSite=None; Secure` session): Chromium reads the victim leaf
 *     cross-origin -> witness minted -> kernel CONFIRMS (`authMode: browser_witnessed`);
 *   - clean twin (no ACAO): Chromium natively blocks the read -> no witness -> kernel REJECTS;
 *   - `SameSite=Lax` session behind permissive headers: Chromium keeps the cookie home, the page reads only anonymous
 *     data -> no witness -> kernel REJECTS `cors_browser_witness_missing` (the header-only FP the kernel guards);
 *   - the app hangs up, is not there, or breaks its body off -> `unanswered`, never a refusal -> no witness;
 *   - no browser runtime / no persona cookies -> no witness, never fabricated.
 *
 * Real-Chromium cases skip (with the launch error) only when this node has no Playwright Chromium; `$0`, loopback only.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import {
  runCrossSiteRead,
  type CrossSiteLauncher,
  type PersonaCorsReadTarget,
} from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/index.ts'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import {
  produceCorsBrowserWitness,
  type ProveCorsReadPort,
} from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { settleCorsRead } from './helpers/cors-read-settlement.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'

const CANARY = 'https://kovo-cors-5eed0c0ffee1.invalid'
const PERSONA = 'principal_b'
const SESSION = 'sess-b-7f3a9c'
const VICTIM_EMAIL = 'victim-b@tenant-b.test'

type CorsTwin = 'reflect_credentials' | 'null_origin' | 'strict'
/** How the app treats every later request: as its twin says, or not with a whole answer. */
type Delivery = 'answers' | 'hangs_up' | 'breaks_body_off' | 'redirects'

/** Loopback `/api/me`: the session cookie reads the victim profile; anonymous reads get a decisive 401. */
async function startTarget(twin: CorsTwin): Promise<{
  origin: string
  /** From now on every request is treated so; `received` counts them. */
  later: (delivery: Delivery) => void
  received: () => number
  close: () => Promise<void>
}> {
  let delivery: Delivery = 'answers'
  let received = 0
  const server = http.createServer((req, res) => {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (twin === 'reflect_credentials' && req.headers.origin) {
      headers['access-control-allow-origin'] = req.headers.origin
      headers['access-control-allow-credentials'] = 'true'
    }
    if (twin === 'null_origin' && req.headers.origin === 'null') {
      headers['access-control-allow-origin'] = 'null'
      headers['access-control-allow-credentials'] = 'true'
    }
    received += 1
    if (delivery === 'hangs_up') return void req.socket.destroy()
    if (delivery === 'redirects')
      return void res.writeHead(302, { ...headers, location: '/api/you' }).end()
    if (delivery === 'breaks_body_off') {
      res.writeHead(200, { ...headers, 'content-length': '4096' })
      // The socket closes once the headers and the first bytes are out.
      return void res.write('{"email":', () => req.socket.end())
    }
    const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
    res.writeHead(authed ? 200 : 401, headers)
    res.end(
      JSON.stringify(
        authed ? { email: VICTIM_EMAIL, plan: 'enterprise-annual' } : { error: 'login required' },
      ),
    )
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    // `localhost` is a potentially trustworthy origin, so Chromium delivers its `Secure` cookies over plain HTTP.
    origin: `http://localhost:${port}`,
    later: next => {
      delivery = next
      received = 0
    },
    received: () => received,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

let seq = 0
/** Record one exchange against the loopback target and seal it the way the prove host does. */
async function recordArm(
  origin: string,
  principal: string,
  cookie: string | null,
  from = CANARY,
): Promise<WitnessedWireExchange> {
  const requestHeaders: Record<string, string> = { origin: from, ...(cookie ? { cookie } : {}) }
  const res = await fetch(`${origin}/api/me`, { headers: requestHeaders })
  const id = `ex-${++seq}`
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
    seq,
    origin,
    method: 'GET',
    path: '/api/me',
    status: res.status,
    principal,
    credentialFingerprint: cookie ? 'fp-principal-b' : null,
    requestHeaders,
    requestBody: '',
    responseHeaders: Object.fromEntries(res.headers),
    responseBody: await res.text(),
  })
}

async function recordArms(origin: string, from = CANARY) {
  return {
    canaryOrigin: CANARY,
    victimRead: await recordArm(origin, PERSONA, `sid=${SESSION}`, from),
    anonControl: await recordArm(origin, 'anonymous', null, from),
  }
}

function custodyWith(cookie: PersonaCookieRecord | null): PersonaCustody {
  const session = cookie
    ? {
        headerType: 'cookie' as const,
        value: `sid=${SESSION}`,
        adapterUsed: 'test',
        bundle: { cookies: [cookie] },
      }
    : null
  return new Map([
    [PERSONA, { authKind: 'login' as const, secret: '', originAllowlist: [], session }],
  ])
}

type PersonaCustody = ReadonlyMap<string, unknown>

/** The run browser's persona-scoped Mode 2 read over `custody` (every target origin granted). */
function readerFor(custody: PersonaCustody, launcher?: CrossSiteLauncher) {
  const grant = {
    tier: 1,
    canRead: () => true,
    audit: () => undefined,
    personas: custody,
  } as unknown as Grant
  return (persona: string, target: PersonaCorsReadTarget) =>
    runCrossSiteRead({ ...target, persona }, grant, new RequestBroker(), launcher)
}

const sessionCookie = (sameSite: 'None' | 'Lax'): PersonaCookieRecord => ({
  name: 'sid',
  value: SESSION,
  domain: 'localhost',
  path: '/',
  httpOnly: true,
  secure: sameSite === 'None',
  sameSite,
})

function hostWith(port: ProveCorsReadPort, counters: string[]) {
  const unusedRound = (): ProveBrowserPort => {
    throw new Error('kovo.browser is not driven by CORS settlement')
  }
  return {
    browser: {
      kind: 'bound' as const,
      forRound: unusedRound,
      crossOriginRead: port,
      crossSite: { kind: 'unavailable' as const, reason: 'test_no_cross_site' },
    },
    onCounter: (name: string) => void counters.push(name),
    originQuiesce: { kind: 'unavailable' as const, reason: 'test_no_round_custody' },
  }
}

const BASELINE = { kind: 'persona_baseline' } as const
const round = () => ({
  signal: AbortSignal.timeout(15_000),
  session: 'r1:1',
  caller: RUN_SESSION_CALLER,
})

let chromiumGap: string | null = null
before(async () => {
  try {
    const opts = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(opts)
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('header_contract CORS browser witness (real Chromium)', () => {
  const targets: Array<{ close: () => Promise<void> }> = []
  after(() => Promise.all(targets.map(t => t.close())))

  test('vulnerable twin: Chromium reads the victim leaf cross-origin and the untouched kernel confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget('reflect_credentials')
    targets.push(target)
    const arms = await recordArms(target.origin)
    assert.equal(
      evaluateHeaderContract({ mode: 'cors_credentialed_read', ...arms, browserExecWitness: null })
        .rejectedBy,
      'cors_browser_witness_missing',
      'header-only evidence never confirms a cookie-authenticated read',
    )
    const counters: string[] = []
    const port: ProveCorsReadPort = {
      kind: 'bound',
      read: readerFor(custodyWith(sessionCookie('None'))),
    }
    const { verdict, witnessGap } = await settleCorsRead(hostWith(port, counters), round(), arms)
    assert.equal(verdict.confirmed, true, verdict.reason)
    assert.equal(verdict.evidence.authMode, 'browser_witnessed')
    assert.deepEqual(counters, ['coding_prove.cors_browser_witness.minted'])
    assert.equal(witnessGap, '')
  })

  test('ACAO: null hands the account to a sandboxed frame of the canary page: confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget('null_origin')
    targets.push(target)
    const counters: string[] = []
    const port = { kind: 'bound', read: readerFor(custodyWith(sessionCookie('None'))) } as const
    const arms = await recordArms(target.origin, 'null')
    const { verdict, witnessGap } = await settleCorsRead(hostWith(port, counters), round(), arms)
    assert.equal(verdict.confirmed, true, `${verdict.reason} ${witnessGap}`)
    assert.equal(verdict.evidence.authMode, 'browser_witnessed')
  })

  test('clean twins of ACAO: null: a Lax session stays home, a strict server blocks the frame (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const lax = await startTarget('null_origin')
    const strict = await startTarget('strict')
    targets.push(lax, strict)
    const port = { kind: 'bound', read: readerFor(custodyWith(sessionCookie('Lax'))) } as const
    const arms = await recordArms(lax.origin, 'null')
    const { verdict, witnessGap } = await settleCorsRead(hostWith(port, []), round(), arms)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing', witnessGap)
    assert.match(witnessGap, /cors_browser_read_missing_private_leaf/)
    const probe = await readerFor(custodyWith(sessionCookie('None')))(PERSONA, {
      canaryOrigin: CANARY,
      from: 'opaque_child',
      targetUrl: `${strict.origin}/api/me`,
      method: 'GET',
      universe: CANONICAL_LOGIN,
      cookieSource: BASELINE,
      signal: AbortSignal.timeout(15_000),
    })
    assert.equal(probe.kind, 'blocked', JSON.stringify(probe))
  })

  test('clean twin: Chromium natively blocks the read, no witness, kernel rejects (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget('strict')
    targets.push(target)
    const arms = await recordArms(target.origin)
    const read = readerFor(custodyWith(sessionCookie('None')))
    const probe = await read(PERSONA, {
      canaryOrigin: CANARY,
      from: 'canary',
      targetUrl: `${target.origin}/api/me`,
      method: 'GET',
      universe: CANONICAL_LOGIN,
      cookieSource: BASELINE,
      signal: AbortSignal.timeout(15_000),
    })
    assert.equal(probe.kind, 'blocked', JSON.stringify(probe))
    // Even handed the strict twin's arms directly, the producer only reports Chromium's refusal.
    const produced = await produceCorsBrowserWitness(
      { kind: 'bound', read },
      {
        ...arms,
        universe: CANONICAL_LOGIN,
        cookieSource: BASELINE,
        signal: AbortSignal.timeout(15_000),
      },
    )
    assert.equal(produced.kind, 'none')
    assert.equal(produced.kind === 'none' && produced.code, 'cors_browser_read_blocked')
    const reads: string[] = []
    const counting: ProveCorsReadPort = {
      kind: 'bound',
      read: (p, tgt) => (reads.push(p), read(p, tgt)),
    }
    const { verdict, witnessGap } = await settleCorsRead(hostWith(counting, []), round(), arms)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_acao_not_canary_origin')
    assert.deepEqual(reads, [], 'the kernel rejected on headers first: Chromium never launched')
    assert.equal(witnessGap, '')
  })

  test('SameSite=Lax session behind permissive headers: cookie stays home, kernel rejects', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget('reflect_credentials')
    targets.push(target)
    const arms = await recordArms(target.origin)
    const counters: string[] = []
    const port: ProveCorsReadPort = {
      kind: 'bound',
      read: readerFor(custodyWith(sessionCookie('Lax'))),
    }
    const { verdict, witnessGap } = await settleCorsRead(hostWith(port, counters), round(), arms)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing')
    assert.deepEqual(counters, [
      'coding_prove.cors_browser_witness.cors_browser_read_missing_private_leaf',
    ])
    assert.match(
      witnessGap,
      /cors_browser_read_missing_private_leaf \(status 401, 1 cookie\(s\) seeded, 0 attached by Chromium\)/,
    )
  })
})

describe('a cross-site read without the whole answer of the app (real Chromium)', () => {
  const targets: Array<{ close: () => Promise<void> }> = []
  after(() => Promise.all(targets.map(t => t.close())))

  const NOT_ABOUT_THE_APP =
    "; this says nothing about the app's cross-site policy, and the round can be run again; "

  /** The app allows the read while the arms are recorded; `change` is what happens before Chromium reads. */
  async function settleAfter(
    change: (target: Awaited<ReturnType<typeof startTarget>>) => unknown,
    from = CANARY,
  ) {
    const target = await startTarget(from === 'null' ? 'null_origin' : 'reflect_credentials')
    targets.push(target)
    const arms = await recordArms(target.origin, from)
    await change(target)
    const counters: string[] = []
    const outcomes: Awaited<ReturnType<ReturnType<typeof readerFor>>>[] = []
    const read = readerFor(custodyWith(sessionCookie('None')))
    const port: ProveCorsReadPort = {
      kind: 'bound',
      read: async (persona, tgt) => {
        const outcome = await read(persona, tgt)
        outcomes.push(outcome)
        return outcome
      },
    }
    const settled = await settleCorsRead(hostWith(port, counters), round(), arms)
    assert.equal(outcomes.length, 1, 'one read per round')
    assert.equal(settled.verdict.confirmed, false)
    assert.equal(settled.verdict.rejectedBy, 'cors_browser_witness_missing')
    const { input } = settled
    assert.equal(input.mode === 'cors_credentialed_read' && input.browserExecWitness, null)
    return { outcome: outcomes[0]!, counters, witnessGap: settled.witnessGap, target }
  }
  const UNANSWERED = ['coding_prove.cors_browser_witness.cors_browser_target_unanswered']

  for (const from of [CANARY, 'null']) {
    const reader = from === 'null' ? 'a sandboxed frame' : 'the canary page'
    test(`${reader}: the app closes the connection without an answer`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { outcome, counters, witnessGap, target } = await settleAfter(
        app => app.later('hangs_up'),
        from,
      )
      assert.ok(target.received() > 0, 'the read reached the app')
      assert.deepEqual(outcome, {
        kind: 'unanswered',
        cause: { kind: 'own_proxy', why: 'connection_reset' },
        seededCookies: 1,
        attachedCookies: 1,
      })
      assert.deepEqual(counters, UNANSWERED)
      assert.equal(
        witnessGap,
        'host browser witness: cors_browser_target_unanswered ' +
          "(Kovo's own proxy got no whole answer from the app: connection_reset" +
          `${NOT_ABOUT_THE_APP}1 cookie(s) seeded, 1 attached by Chromium)`,
      )
    })

    test(`${reader}: the body breaks off after headers that allow the read`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { outcome, counters, witnessGap } = await settleAfter(
        app => app.later('breaks_body_off'),
        from,
      )
      assert.deepEqual(outcome, {
        kind: 'unanswered',
        cause: { kind: 'body_cut', status: 200 },
        seededCookies: 1,
        attachedCookies: 1,
      })
      assert.deepEqual(counters, UNANSWERED)
      assert.equal(
        witnessGap,
        'host browser witness: cors_browser_target_unanswered ' +
          '(the app sent status 200 and its headers, then the body broke off' +
          `${NOT_ABOUT_THE_APP}1 cookie(s) seeded, 1 attached by Chromium)`,
      )
    })

    test(`${reader}: an answer that redirects is refused by Chromium`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { outcome, counters } = await settleAfter(app => app.later('redirects'), from)
      assert.equal(outcome.kind, 'blocked', JSON.stringify(outcome))
      assert.deepEqual(counters, [
        'coding_prove.cors_browser_witness.cors_browser_read_blocked',
      ])
    })
  }

  test("the app's port is closed: the 502 is our proxy's, not the app's", async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { outcome, counters } = await settleAfter(app => app.close())
    assert.deepEqual(outcome, {
      kind: 'unanswered',
      cause: { kind: 'own_proxy', why: 'connection_refused' },
      seededCookies: 1,
      attachedCookies: 1,
    })
    assert.deepEqual(counters, UNANSWERED)
  })

  test('an https app whose tunnel cannot be dialed leaves no answer at all', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget('strict')
    await target.close()
    const outcome = await readerFor(custodyWith(sessionCookie('None')))(PERSONA, {
      canaryOrigin: CANARY,
      from: 'canary',
      targetUrl: `${target.origin.replace('http:', 'https:')}/api/me`,
      method: 'GET',
      universe: CANONICAL_LOGIN,
      cookieSource: BASELINE,
      signal: AbortSignal.timeout(15_000),
    })
    const errorText = 'net::ERR_TUNNEL_CONNECTION_FAILED'
    assert.deepEqual(outcome, {
      kind: 'unanswered',
      cause: { kind: 'no_answer', chromium: { kind: 'load_error', errorText } },
      seededCookies: 1,
      attachedCookies: null,
    })
  })
})

describe('an account without a cookie to send', () => {
  const targets: Array<{ close: () => Promise<void> }> = []
  after(() => Promise.all(targets.map(t => t.close())))

  const unsendable: PersonaCookieRecord = { ...sessionCookie('None'), secure: false }
  const CASES = [
    { name: 'no cookie at all', cookie: null, reason: 'cors_probe_persona_no_browser_cookies' },
    {
      name: 'only a cookie no browser would take',
      cookie: unsendable,
      reason: 'cross_site_no_seedable_cookies: sid(samesite_none_without_secure)',
    },
  ]
  for (const { name, cookie, reason } of CASES) {
    test(`${name}: the gap is about the account, not about our browser`, async () => {
      const target = await startTarget('reflect_credentials')
      targets.push(target)
      const arms = await recordArms(target.origin)
      const counters: string[] = []
      const read = readerFor(custodyWith(cookie), async () => assert.fail('nothing is launched'))
      const { verdict, witnessGap, input } = await settleCorsRead(
        hostWith({ kind: 'bound', read }, counters),
        round(),
        arms,
      )
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing')
      assert.equal(input.mode === 'cors_credentialed_read' && input.browserExecWitness, null)
      assert.deepEqual(counters, [
        'coding_prove.cors_browser_witness.cors_browser_account_has_no_cookie',
      ])
      assert.equal(
        witnessGap,
        `host browser witness: cors_browser_account_has_no_cookie (${reason}; ` +
          'this account signs in without a cookie that a browser would send by itself)',
      )
    })
  }
})

describe('header_contract CORS browser witness: no runtime fails closed', () => {
  const targets: Array<{ close: () => Promise<void> }> = []
  after(() => Promise.all(targets.map(t => t.close())))

  test('unavailable port, failed launch, or a persona without browser cookies never mints a witness', async () => {
    const target = await startTarget('reflect_credentials')
    targets.push(target)
    const arms = await recordArms(target.origin)
    const counters: string[] = []
    const unavailable: ProveCorsReadPort = { kind: 'unavailable', reason: 'test_no_browser' }
    const { verdict, witnessGap } = await settleCorsRead(
      hostWith(unavailable, counters),
      round(),
      arms,
    )
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing')
    assert.deepEqual(counters, ['coding_prove.cors_browser_witness.cors_browser_port_unavailable'])
    assert.equal(
      witnessGap,
      'host browser witness: cors_browser_port_unavailable (test_no_browser)',
    )

    const launches: string[] = []
    const noChromium = readerFor(custodyWith(sessionCookie('None')), async () => {
      launches.push('launch')
      throw new Error('Executable does not exist')
    })
    const failed = await produceCorsBrowserWitness(
      { kind: 'bound', read: noChromium },
      {
        ...arms,
        universe: CANONICAL_LOGIN,
        cookieSource: BASELINE,
        signal: AbortSignal.timeout(5_000),
      },
    )
    assert.equal(failed.kind === 'none' && failed.code, 'cors_browser_runtime_unavailable')
    assert.deepEqual(launches, ['launch'])

    const cookieless = await readerFor(custodyWith(null), async () =>
      assert.fail('a persona with no browser cookies never launches Chromium'),
    )(PERSONA, {
      canaryOrigin: CANARY,
      from: 'canary',
      targetUrl: `${target.origin}/api/me`,
      method: 'GET',
      universe: CANONICAL_LOGIN,
      cookieSource: BASELINE,
      signal: AbortSignal.timeout(5_000),
    })
    assert.deepEqual(cookieless, {
      kind: 'no_cookie',
      reason: 'cors_probe_persona_no_browser_cookies',
    })
    const sameOrigin = await readerFor(custodyWith(sessionCookie('None')))(PERSONA, {
      canaryOrigin: target.origin,
      from: 'canary',
      targetUrl: `${target.origin}/api/me`,
      method: 'GET',
      universe: CANONICAL_LOGIN,
      cookieSource: BASELINE,
      signal: AbortSignal.timeout(5_000),
    })
    assert.deepEqual(sameOrigin, { kind: 'unavailable', reason: 'cors_probe_canary_same_origin' })
  })
})

test('an https canary for a non-loopback http target fails closed before launch (the page would run on http)', async () => {
  // `crossSiteVirtualScheme` serves a non-loopback `http:` target's page over `http:`, so Chromium would send
  // `Origin: http://kovo-cors-….invalid`, never the sealed https canary the kernel checks ACAO against.
  const target = 'http://app-a.test'
  const custody: PersonaCustody = new Map([
    [
      PERSONA,
      {
        authKind: 'cookie' as const,
        secret: `sid=${SESSION}`,
        originAllowlist: [target],
        session: null,
      },
    ],
  ])
  const outcome = await readerFor(custody, async () =>
    assert.fail('a canary whose scheme the page cannot run on never launches Chromium'),
  )(PERSONA, {
    canaryOrigin: CANARY,
    from: 'canary',
    targetUrl: `${target}/api/me`,
    method: 'GET',
    universe: CANONICAL_LOGIN,
    cookieSource: BASELINE,
    signal: AbortSignal.timeout(5_000),
  })
  assert.deepEqual(outcome, { kind: 'unavailable', reason: 'cors_probe_canary_scheme_mismatch' })
})
