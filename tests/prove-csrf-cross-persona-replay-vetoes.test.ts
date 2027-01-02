/**
 * Rung-1 (<5s, $0) `csrf_bypass` FP guards (pmr-40dc6cef74a7, pmr-c02710eddffa): another persona's replay shows a kept
 * control value is no token only when the replay's own write put the value there, on the control's kind of credential.
 * The target checks its session-bound token on every cookie request, so a probe that keeps the real token is no bypass.
 * It answers a refused token with `200` and writes nothing, and it also (all safe):
 *  - reflects an `x-note` request header, and (under `/flash`) a cookie the refusal itself set, in the profile JSON;
 *  - offers a GET setter, and exempts bearer requests from the token check (no browser attaches that header).
 * Under `/open` the token is not checked at all: the true positive the guards must keep.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const VICTIM = { sid: 'victim-session-41b7d0c9', token: 'tok-victim-5d1f80b2c97e' }
const PEER = { sid: 'peer-session-9e02a6f1', token: 'tok-peer-c03a77e1d4b8' }
const BEARER = 'peer-bearer-7c1e55d2a90b'

async function runtimeFor(t: TestContext) {
  const names = new Map<string, string>()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://app.invalid')
      const [, base = '', path] = url.pathname.split('/')
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const cookie = req.headers.cookie ?? ''
      const bearer = req.headers.authorization === `Bearer ${BEARER}`
      const session = [VICTIM, PEER].find(u => cookie.includes(`sid=${u.sid}`))
      if (session === undefined && !bearer) return send(401, {})
      if (session) res.setHeader('set-cookie', `sid=${session.sid}; Path=/; Secure; SameSite=None`)
      const key = `${base}/${session?.sid ?? BEARER}`
      if (path === 'locale') return send(200, { locale: `locale-of-${session?.sid ?? 'bearer'}` })
      if (path === 'rename') {
        names.set(key, url.searchParams.get('name') ?? '')
        return send(200, { ok: true })
      }
      if (req.method === 'GET') {
        const flash = /(?:^|;\s*)flash=([^;]*)/.exec(cookie)?.[1] ?? null
        const note = req.headers['x-note'] ?? null
        return send(200, { name: names.get(key) ?? 'initial', note, flash })
      }
      const body = JSON.parse(raw) as Record<string, unknown>
      if (base !== 'open' && !bearer && body['_csrf'] !== session?.token) {
        if (base === 'flash') res.setHeader('set-cookie', `flash=${String(body['name'])}; Path=/`)
        return send(200, { ok: true })
      }
      names.set(key, String(body['name']))
      send(200, { ok: true })
    })
  })
  const member = (id: string) => ({ tenant: `t-${id}`, role: 'member' })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      victim: { ...member('victim'), cookies: { sid: VICTIM.sid } },
      peer: { ...member('peer'), cookies: { sid: PEER.sid } },
      bearer: { ...member('bearer'), headers: { authorization: `Bearer ${BEARER}` } },
    },
  })
  t.after(() => rt.dispose())
  return async (script: string, base = '/strict'): Promise<ProofScriptOutcome> =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base },
    })) as ProofScriptOutcome
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

/** The issued locale changed beside the kept token (hardcoded: no response issues it), after a replay by `peer`. */
const script = (replay: string, peer: 'peer' | 'bearer' = 'peer'): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const victim = kovo.user('victim'), peer = kovo.user('${peer}')
  const locale = await (await victim.fetch(kovo.args.base + '/locale')).json()
  const sent = { name: kovo.mint('victimCanary'), locale: locale.locale, _csrf: '${VICTIM.token}' }
  const write = json => ({ method: 'POST', json, csrf: 'omit' })
  await peer.fetch(kovo.args.base + '/locale')
  ${replay}
  const kept = { locale: 'locale-fr-52', _csrf: '${VICTIM.token}' }
  await kovo.control(() => victim.fetch(url, write(sent)))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, write({ name: 'anon-name-1', ...kept })))
  const headers = {
    origin: 'https://fixture-e.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    'content-type': 'text/plain',
  }
  await kovo.probe(
    () => victim.fetch(url, { method: 'POST', headers, body: JSON.stringify({ name: c, ...kept }), csrf: 'omit' }),
    { observe: () => victim.fetch(url) },
  )`

const PLAIN = 'await peer.fetch(url); await peer.fetch(url, write(sent)); await peer.fetch(url)'

const refused = (out: ProofScriptOutcome, label: string): void => {
  assert.equal(out.confirmed, false, `${label}: ${brief(out)}`)
  assert.match(out.reasonCode ?? '', /probe_token_not_bypassed/, `${label}: ${brief(out)}`)
}

describe('csrf_bypass: a value the replay did not write is no persisted replay (0 FP)', () => {
  it('a readback whose own request carries the value only reflects it', async t => {
    const prove = await runtimeFor(t)
    const noted = `{ headers: { 'x-note': sent.name } }`
    refused(
      await prove(
        script(
          `await peer.fetch(url); await peer.fetch(url, write(sent)); await peer.fetch(url, ${noted})`,
        ),
      ),
      'reflected header',
    )
  })

  it('a cookie the refused replay set is reflected, not persisted', async t => {
    refused(await (await runtimeFor(t))(script(PLAIN), '/flash'), 'reflected cookie')
  })

  it('a GET setter inside the window may have stored the value', async t => {
    const setter = `await peer.fetch(kovo.args.base + '/rename?name=' + sent.name)`
    for (const replay of [
      `await peer.fetch(url); ${setter}; await peer.fetch(url, write(sent)); await peer.fetch(url)`,
      `await peer.fetch(url); await peer.fetch(url, write(sent)); ${setter}; await peer.fetch(url)`,
    ])
      refused(await (await runtimeFor(t))(script(replay)), replay)
  })
})

describe('csrf_bypass: a replay on another kind of credential', () => {
  it('a bearer peer the target exempts from the token check proves nothing', async t => {
    refused(await (await runtimeFor(t))(script(PLAIN, 'bearer')), 'bearer peer')
  })
})

describe('csrf_bypass: the guards keep a real bypass (TP twin)', () => {
  it('confirms when a cookie peer persists the replay, an unrelated GET inside the window', async t => {
    const prove = await runtimeFor(t)
    const replay = `await peer.fetch(url); await peer.fetch(url, write(sent))
      await peer.fetch(kovo.args.base + '/locale'); await peer.fetch(url)`
    const out = await prove(script(replay), '/open')
    assert.equal(out.confirmed, true, brief(out))
  })
})
