// @kernel
/**
 * recall-14cab6a6c8: `forced_session_invalidation` refused a really ended session once its credential was redirected to
 * the login page on another target, although any anonymous caller gets that very redirect there. The round now proves a
 * redirect public by its wire difference alone (status, raw `Location`, `Set-Cookie`, body), never by where it leads.
 * pmr-fad132589de5: a cut or folded response header is never compared as a whole one.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const NOT_ENDED = 'forced_session_invalidation_victim_session_not_ended'

// ===== Kernel =====

type Input = Omit<ForcedSessionInvalidationInput, 'transcript'> & {
  readonly victimAliveBefore: ProtocolReadArm
  readonly transcript: readonly ProtocolReadArm[]
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-fsi-early-anonymous-denial-c1d289c7ba12-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly publicDataPins: readonly { readonly id: string; readonly input: Input }[] }
/** Host order: ctrl-before (1), victim-before (2), probe (3), victim-after (4), ctrl-after (5), anon-last (6). */
const PINNED = CORPUS.publicDataPins.find(
  p => p.id === 'live-bystander-anonymous-read-denied-last',
)!.input
/** Ten times the room between the pinned arms, so an exchange fits between any two (the probe is seq 30). */
const spread = (x: ProtocolReadArm): ProtocolReadArm => ({
  ...x,
  seq: x.seq * 10,
  startedAtMs: x.seq * 100,
  endedAtMs: x.seq * 100 + 5,
})
const LIVE = Object.fromEntries(
  Object.entries(PINNED).map(([k, v]) => {
    if (Array.isArray(v)) return [k, v.map(spread)]
    return [k, v !== null && typeof v === 'object' ? spread(v as ProtocolReadArm) : v]
  }),
) as unknown as Input

const judge = (...extra: readonly ProtocolReadArm[]): string | null => {
  const v = evaluateForcedSessionInvalidation({
    ...LIVE,
    transcript: [...LIVE.transcript, ...extra].sort((a, b) => a.seq - b.seq),
  })
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

type Over = Partial<ProtocolReadArm>
const ORDERS = '/account/orders'
const to = (location: string, more: Readonly<Record<string, string>> = {}): Over => ({
  responseHeaders: { location, ...more },
})
/** The owner's `GET /account/orders`, answered `302 Location: /login` with an empty body unless `over` says else. */
const owner = (seq: number, over: Over = {}): ProtocolReadArm => {
  const { responseJson: _json, ...read } = LIVE.victimAliveBefore
  return {
    ...read,
    exchangeId: `x-${seq}`,
    seq,
    startedAtMs: seq * 10,
    endedAtMs: seq * 10 + 5,
    pathAndQuery: ORDERS,
    status: 302,
    responseBody: '',
    ...to('/login'),
    ...over,
  }
}
const anon = (seq: number, over: Over = {}): ProtocolReadArm =>
  owner(seq, { principalId: null, credentialFingerprint: null, ...over })
/** Both callers get the same answer. */
const both = (over: Over): string | null => judge(owner(70, over), anon(80, over))

const CLEAN: Over = { responseHeaderTruncated: false, responseLocationCount: 1 }

describe('a redirect any anonymous caller gets says nothing of the session (@kernel)', () => {
  it('TP: the anonymous redirect after the probe confirms, before or after the owner read', () => {
    assert.equal(judge(owner(70), anon(80)), 'confirmed')
    assert.equal(judge(anon(65), owner(70)), 'confirmed')
  })
  for (const [name, over] of Object.entries<Over>({
    'an arbitrary path': to('/auth/signin'),
    'a non-English path': to('/connexion?suite=%2Fcommandes'),
    'attested clean header custody': CLEAN,
    'the same Set-Cookie': to('/login', { 'set-cookie': 'flash=expired; Path=/' }),
    'the same HTML body': { responseBody: '<a href="/login">Found</a>' },
    'a 307': { status: 307 },
  }))
    it(`TP: ${name} on both answers confirms`, () => assert.equal(both(over), 'confirmed'))
  it('TP: another Date and request id on each answer confirms', () => {
    const noisy = (n: number): Over =>
      to('/login', { Date: `Sun, 27 Dec 2026 10:00:0${n} GMT`, 'X-Request-Id': `req-${n}` })
    assert.equal(judge(owner(70, noisy(1)), anon(80, noisy(2))), 'confirmed')
  })
  it('FP: another value of a header both answers carry rejects, and so does a masked one', () => {
    const viewer = (v: string): Over => to('/login', { 'x-viewer': v })
    assert.equal(both(viewer('none')), 'confirmed')
    assert.equal(judge(owner(70, viewer('alex')), anon(80, viewer('none'))), NOT_ENDED)
    assert.equal(both(viewer('[redacted]')), NOT_ENDED)
  })
  it('TP: an anonymous redirect elsewhere from before the probe does not hide a matching later one', () => {
    assert.equal(judge(anon(15, to('/welcome')), owner(70), anon(80)), 'confirmed')
  })
})

describe('a redirect that differs from the anonymous one shows the session alive (@kernel)', () => {
  const cookies = { 'set-cookie': 'sid=next; HttpOnly' }
  const cleared = { 'set-cookie': 'sid=; Max-Age=0' }
  for (const [name, over] of Object.entries<Over>({
    'another path': to('/dashboard'),
    'another fragment': to('/login#live-tok'),
    'another query': to('/login?next=%2Faccount'),
    'another spelling of the same URL': to('/./login'),
    'another status': { status: 307 },
    'a refreshed session cookie': to('/login', cookies),
    'a cleared session cookie': to('/login', cleared),
    'a personalized body': { responseBody: '<p>Hi alex</p>' },
    'a renewed credential in another header': to('/login', { 'x-renewed-token': 'tok-next' }),
  }))
    it(`FP: ${name} rejects, on either answer`, () => {
      assert.equal(judge(owner(70, over), anon(80)), NOT_ENDED)
      assert.equal(judge(owner(70), anon(80, over)), NOT_ENDED)
    })
})

describe('a redirect that is not read whole proves nothing (@kernel)', () => {
  const long = 'a'.repeat(2048)
  const { responseHeaders: _headers, ...unrecorded } = owner(70)
  const cut: Record<string, Over> = {
    'a cut Set-Cookie line': { responseSetCookieHeaderTruncated: true },
    'a cut header value': { responseHeaderTruncated: true },
    'a repeated raw Location': { responseLocationCount: 2 },
    'no raw Location line': { responseLocationCount: 0 },
    'a Location at the ceiling': to(`/${long}`.slice(0, 2048)),
    'a Set-Cookie at the ceiling': to('/login', { 'set-cookie': long }),
    'a cut body': {
      ...to('/login', { 'content-length': '900' }),
      responseBody: '<p>Hi',
    },
    'two recorded Location names': { responseHeaders: { location: '/login', Location: '/login' } },
    'an empty Location': to(''),
    'a 304 with no Location': { status: 304, responseHeaders: {} },
    'a 302 with no Location': { responseHeaders: {} },
  }
  for (const [name, over] of Object.entries(cut)) {
    it(`FP: ${name} on both answers rejects`, () => assert.equal(both(over), NOT_ENDED))
    it(`FP: ${name} on one answer rejects`, () => {
      assert.equal(judge(owner(70, over), anon(80)), NOT_ENDED)
      assert.equal(judge(owner(70), anon(80, over)), NOT_ENDED)
    })
  }
  it('FP: an unrecorded header plane rejects', () => {
    assert.equal(judge(unrecorded, anon(80)), NOT_ENDED)
  })
  it('TP twin: a Location one character under the ceiling confirms', () => {
    assert.equal(both(to(`/${long}`.slice(0, 2047))), 'confirmed')
  })
})

describe('only every same-state anonymous replay proves a redirect public (@kernel)', () => {
  it('FP: a lone owner redirect rejects', () => assert.equal(judge(owner(70)), NOT_ENDED))
  it('FP: a mutating POST redirected like the anonymous one rejects', () => {
    const post: Over = { method: 'POST', status: 303, requestBody: '{"sku":"s1"}', ...to('/done') }
    assert.equal(both(post), NOT_ENDED)
  })
  it('FP: an anonymous redirect from before the probe rejects, whatever the probe verb', () => {
    assert.equal(judge(anon(15), owner(70)), NOT_ENDED)
    const { requestBody: _body, ...rest } = LIVE.probe as ProtocolReadArm
    const probe: ProtocolReadArm = { ...rest, method: 'GET' }
    const verdict = (...extra: readonly ProtocolReadArm[]) =>
      evaluateForcedSessionInvalidation({
        ...LIVE,
        probe,
        transcript: [
          ...LIVE.transcript.map(x => (x.exchangeId === probe.exchangeId ? probe : x)),
          ...extra,
        ].sort((a, b) => a.seq - b.seq),
      })
    assert.equal(verdict(owner(70), anon(80)).confirmed, true)
    assert.equal(verdict(anon(15), owner(70)).rejectedBy, NOT_ENDED)
  })
  it('FP: a write between, or concurrent with, the two reads rejects; one after both does not', () => {
    const write = (seq: number, over: Over = {}): ProtocolReadArm =>
      owner(seq, {
        principalId: 'bob',
        credentialFingerprint: 'fp-bob',
        method: 'POST',
        pathAndQuery: '/publish',
        requestBody: '{}',
        ...over,
      })
    assert.equal(judge(owner(70), write(75), anon(80)), NOT_ENDED)
    assert.equal(judge(owner(70), anon(80), write(90, { startedAtMs: 702 })), NOT_ENDED)
    assert.equal(judge(owner(70), anon(80), write(90)), 'confirmed')
  })
  for (const [name, over] of Object.entries<Over>({
    'was served': { status: 200, responseHeaders: {}, responseBody: '{"orders":[]}' },
    'was refused': { status: 401, responseHeaders: {} },
    'was sent elsewhere': to('/welcome'),
    'was cut': { responseHeaderTruncated: true },
  }))
    it(`FP: one more anonymous replay that ${name} rejects`, () => {
      assert.equal(judge(owner(70), anon(75, over), anon(80)), NOT_ENDED)
      assert.equal(judge(owner(70), anon(75), anon(80, over)), NOT_ENDED)
    })
  it('FP: an anonymous redirect of another query proves nothing', () => {
    assert.equal(judge(owner(70), anon(80, { pathAndQuery: `${ORDERS}?page=2` })), NOT_ENDED)
  })
  it('FP: a redirect of the ended read itself rejects', () => {
    const { pathAndQuery } = LIVE.victimAliveBefore
    assert.equal(both({ pathAndQuery }), NOT_ENDED)
  })
})

// ===== Loopback =====

const TOKENS = {
  victor: 'tok-victor-7c1a9e2f',
  carol: 'tok-carol-3b8d0e41',
  bob: 'tok-bob-9f2c6a15',
}
const ROUND = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('victimAliveBefore', () => kovo.user('victor').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }))
await kovo.control('victimAfter', () => kovo.user('victor').fetch('/me'))
await kovo.control('controlAfter', () => kovo.user('carol').fetch('/me'))
await kovo.user('victor').fetch('/page', { redirect: 'manual' })
await kovo.user('anonymous').fetch('/page', { redirect: 'manual' })
`
type Page = (res: ServerResponse, live: boolean) => void
/** Ends `res` as a `302` with these raw header lines (a repeated name stays two lines). */
const redirect = (res: ServerResponse, ...lines: readonly (readonly [string, string])[]): void => {
  res.writeHead(302, lines.flat())
  res.end()
}

/** `/rp/hint` ends the hinted persona's newest login, or only makes its next `/me` miss a cache once. */
async function prove(
  t: { readonly after: (fn: () => unknown) => void },
  effect: 'ends_session' | 'one_cache_miss',
  page: Page,
  method: 'GET' | 'HEAD' = 'GET',
) {
  const live = new Set(Object.values(TOKENS))
  const newest = new Map<string, string>(Object.entries(TOKENS))
  const missOnce = new Set<string>()
  const seen: string[] = []
  let minted = 0
  const srv = createServer((req, res) => {
    req.resume()
    const url = new URL(req.url ?? '/', 'http://x')
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const send = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (url.pathname === '/page') {
      seen.push(`${token === '' ? 'anonymous' : 'signed'} ${live.has(token) ? 'live' : 'dead'}`)
      return page(res, live.has(token))
    }
    if (url.pathname === '/rp/hint') {
      const target = newest.get(url.searchParams.get('hint') ?? '')
      if (target && effect === 'ends_session') live.delete(target)
      else if (target) missOnce.add(target)
      return send(200, { ok: true })
    }
    const status = live.has(token) && !missOnce.delete(token) ? 200 : 401
    return send(status, status === 200 ? { token: token.slice(0, 9) } : {})
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: Object.fromEntries(
      Object.entries(TOKENS).map(([id, token]) => [
        id,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
    mintIsolatedSession: async (input: { personaHandle: string }) => {
      const persona = Object.keys(TOKENS).find(p => input.personaHandle.includes(p))
      assert.ok(persona, input.personaHandle)
      const token = `tok-login-${++minted}-${persona}-5d2c8e1a`
      live.add(token)
      newest.set(persona, token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script: ROUND.replaceAll("redirect: 'manual'", `method: '${method}', redirect: 'manual'`),
  })
  return { out, seen }
}

describe('forced_session_invalidation over 127.0.0.1 with a later redirect of another page', () => {
  it('TP: a revoked session sent to the login page like an anonymous caller confirms', async t => {
    const page: Page = (res, live) => redirect(res, ['Location', live ? '/dashboard' : '/login'])
    const { out, seen } = await prove(t, 'ends_session', page)
    assert.deepEqual(seen.slice(0, 2), ['signed dead', 'anonymous dead'])
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('TP: a revoked session redirected with another request id each time confirms', async t => {
    let n = 0
    const page: Page = res => redirect(res, ['Location', '/login'], ['X-Request-Id', `r-${++n}`])
    const { out } = await prove(t, 'ends_session', page)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  const PAD = 'p'.repeat(2100)
  const JSON_LINE = ['Content-Type', 'application/json'] as const
  for (const [name, page] of Object.entries<Page>({
    'another Location for the live session': (res, live) =>
      redirect(res, ['Location', live ? '/dashboard' : '/login']),
    'a renewed credential in another header of the same redirect': (res, live) =>
      redirect(
        res,
        ['Location', '/login'],
        ...(live ? [['X-Renewed-Token', 'tok-next-5d2c8e1a'] as const] : []),
      ),
    'a renewed credential in another header of the same public page': (res, live) => {
      res.writeHead(200, [...JSON_LINE, ...(live ? ['X-Renewed-Token', 'tok-next-5d2c8e1a'] : [])])
      res.end('{"news":[{"id":"p1"}]}')
    },
    'another 2xx status of the same public page': (res, live) => {
      res.writeHead(live ? 203 : 200, [...JSON_LINE])
      res.end('{"news":[{"id":"p1"}]}')
    },
    'another row order of the same public page': (res, live) => {
      res.writeHead(200, [...JSON_LINE])
      res.end(JSON.stringify({ news: live ? ['p2', 'p1'] : ['p1', 'p2'] }))
    },
    'a second raw Location line for the live session': (res, live) =>
      redirect(res, ['Location', '/login'], ...(live ? [['Location', '/dashboard'] as const] : [])),
    'a Location that differs past the header ceiling': (res, live) =>
      redirect(res, ['Location', `/login?p=${PAD}${live ? 'live' : 'none'}`]),
    'the same Location beside a header cut at the ceiling': (res, live) =>
      redirect(res, ['Location', '/login'], ['X-State', `${PAD}${live ? 'live' : 'none'}`]),
    'a 200 whose Set-Cookie differs past the header ceiling': (res, live) => {
      res.writeHead(200, [
        ...JSON_LINE,
        'Set-Cookie',
        `seen=${PAD}${live ? 'live' : 'none'}; Path=/`,
      ])
      res.end('{"news":[{"id":"p1"}]}')
    },
  }))
    it(`FP: one transient 401, then ${name}, rejects`, async t => {
      const { out, seen } = await prove(t, 'one_cache_miss', page)
      assert.deepEqual(seen, ['signed live', 'anonymous dead'])
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, NOT_ENDED, JSON.stringify(out))
    })
  const headPage =
    (length: (live: boolean) => string): Page =>
    (res, live) => {
      res.writeHead(200, ['Content-Type', 'text/html', 'Content-Length', length(live)])
      res.end()
    }
  it('FP: one transient 401, then a HEAD page of another Content-Length, rejects', async t => {
    const page = headPage(live => (live ? '5321' : '812'))
    const { out, seen } = await prove(t, 'one_cache_miss', page, 'HEAD')
    assert.deepEqual(seen, ['signed live', 'anonymous dead'])
    assert.equal(out.reasonCode, NOT_ENDED, JSON.stringify(out))
  })
  it('TP: a revoked session answered the same HEAD page as an anonymous caller confirms', async t => {
    const page = headPage(live => (live ? '5321' : '812'))
    const { out } = await prove(t, 'ends_session', page, 'HEAD')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  it('FP: one transient 401, then a page that differs in one octet that is no UTF-8, rejects', async t => {
    const page: Page = (res, live) => {
      res.writeHead(200, ['Content-Type', 'text/plain; charset=iso-8859-1'])
      res.end(Buffer.from([0x4a, live ? 0xe9 : 0xe8]))
    }
    const { out } = await prove(t, 'one_cache_miss', page)
    assert.equal(out.reasonCode, NOT_ENDED, JSON.stringify(out))
  })
})
