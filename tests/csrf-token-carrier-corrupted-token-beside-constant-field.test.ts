/**
 * Rung-1 (<5s, $0) `csrf_bypass` recall (recall-0d996915ec): a route requires a constant `op` field no response ever
 * issued, so the probe that corrupts the issued token must keep it. On the wire that is the shape of a probe keeping
 * the real, unattested token beside a changed locale, so the kept value vetoes until another persona's persisted
 * replay of the control's own values shows it is bound to nobody. Every token here is bound to its user's session.
 *  - `vuln` checks only that a token is present; `clean` checks it.
 *  - `soft` checks it too, but answers a refused token with `200` and writes nothing.
 *  - `either` accepts a valid token in `locale` or `_csrf`: a replayer's own token must never stand in.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const USERS = {
  victim: { sid: 'victim-session-41b7d0c9', token: 'tok-victim-5d1f80b2c97e' },
  peer: { sid: 'peer-session-9e02a6f1', token: 'tok-peer-c03a77e1d4b8' },
} as const
type User = keyof typeof USERS
type Variant = 'vuln' | 'clean' | 'soft' | 'either'

async function runtimeFor(t: TestContext) {
  const names = new Map<string, string>()
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const [, variant = '', path] = (req.url ?? '/').split('/')
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const cookie = req.headers.cookie ?? ''
      const user = (Object.keys(USERS) as User[]).find(u => cookie.includes(`sid=${USERS[u].sid}`))
      if (user === undefined) return send(401, {})
      const { sid, token } = USERS[user]
      res.setHeader('set-cookie', `sid=${sid}; Path=/; Secure; SameSite=None`)
      if (path === 'boot') return send(200, { token })
      if (path === 'locale') return send(200, { locale: `locale-of-${user}` })
      const key = `${variant}/${user}`
      if (req.method === 'GET') return send(200, { name: names.get(key) ?? 'initial' })
      const body = JSON.parse(raw) as Record<string, unknown>
      if (variant === 'vuln' && body['op'] !== 'save-profile') return send(400, {})
      const passes =
        variant === 'vuln'
          ? typeof body['_csrf'] === 'string'
          : body['_csrf'] === token || (variant === 'either' && body['locale'] === token)
      if (!passes) return variant === 'soft' ? send(200, { ok: true }) : send(403, {})
      names.set(key, String(body['name']))
      send(200, { ok: true })
    })
  })
  const persona = (u: User) => ({
    tenant: `t-${u}`,
    role: 'member',
    cookies: { sid: USERS[u].sid },
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: persona('victim'), peer: persona('peer') },
  })
  t.after(() => rt.dispose())
  return async (script: string, variant: Variant): Promise<ProofScriptOutcome> =>
    (await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: `/${variant}` },
    })) as ProofScriptOutcome
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

interface Round {
  /** JS source of the control's fields beside `name`; `boot` and `locale` are the victim's own responses. */
  readonly control: string
  /** JS source of the probe's fields beside the canary `name`. */
  readonly probe: string
  /** JS source run after the control is composed (a fresh name: the confirmation round runs the script again) (`sent`), before it is sent; `replay` brackets a peer write. */
  readonly evidence: string
}

const script = ({ control, probe, evidence }: Round): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const victim = kovo.user('victim'), peer = kovo.user('peer')
  const boot = await (await victim.fetch(kovo.args.base + '/boot')).json()
  const locale = await (await victim.fetch(kovo.args.base + '/locale')).json()
  const sent = { name: kovo.mint('victimCanary'), ...(${control}) }
  const write = json => ({ method: 'POST', json, csrf: 'omit' })
  const replay = async json => {
    await peer.fetch(url)
    await peer.fetch(url, write(json))
    await peer.fetch(url)
  }
  ${evidence}
  await kovo.control(() => victim.fetch(url, write(sent)))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, write({ name: 'anon-name-1', ...(${probe}) })))
  const headers = {
    origin: 'https://fixture-e.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    'content-type': 'text/plain',
  }
  await kovo.probe(
    () => victim.fetch(url, {
      method: 'POST', headers, body: JSON.stringify({ name: c, ...(${probe}) }), csrf: 'omit',
    }),
    { observe: () => victim.fetch(url) },
  )`

/** The issued token corrupted beside the constant the route requires. */
const CONSTANT = {
  control: `{ op: 'save-profile', _csrf: boot.token }`,
  probe: `{ op: 'save-profile', _csrf: 'never-issued-0000' }`,
}
/** The issued locale changed beside the real token, which the script hardcodes (no response of the round issues it). */
const KEPT_TOKEN = {
  control: `{ locale: locale.locale, _csrf: '${USERS.victim.token}' }`,
  probe: `{ locale: 'locale-fr-52', _csrf: '${USERS.victim.token}' }`,
}
const keptTokenScript = (evidence: string): string =>
  script({ ...KEPT_TOKEN, evidence }).replace("'/boot'", "'/locale'")

const refused = (out: ProofScriptOutcome, label: string): void => {
  assert.equal(out.confirmed, false, `${label}: ${brief(out)}`)
  assert.match(out.reasonCode ?? '', /probe_token_not_bypassed/, `${label}: ${brief(out)}`)
}

describe('csrf_bypass: a corrupted issued token beside a constant the route requires', () => {
  it('confirms on the vulnerable twin once a peer replay persists; the clean twin never does', async t => {
    const prove = await runtimeFor(t)
    const round = script({ ...CONSTANT, evidence: 'await replay(sent)' })
    const vuln = await prove(round, 'vuln')
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await prove(round, 'clean')
    assert.equal(clean.confirmed, false, brief(clean))
  })

  it('without a replay the kept value still vetoes, and the hint names the missing evidence', async t => {
    const prove = await runtimeFor(t)
    const out = await prove(script({ ...CONSTANT, evidence: '' }), 'vuln')
    refused(out, 'no replay')
    assert.match(out.hint ?? '', /as another user, send the exact control request/)
  })

  it('a replay with another value, or without its own readbacks, is no evidence', async t => {
    const prove = await runtimeFor(t)
    for (const evidence of [
      `await replay({ ...sent, _csrf: 'peer-made-1111' })`,
      'await peer.fetch(url, write(sent))',
      'await peer.fetch(url, write(sent)); await peer.fetch(url)',
    ])
      refused(await prove(script({ ...CONSTANT, evidence }), 'vuln'), evidence)
  })
})

describe('csrf_bypass: a changed issued field beside the kept real token never confirms (0 FP)', () => {
  it('a target that refuses the replayed token, with 403 or with a silent 200', async t => {
    const prove = await runtimeFor(t)
    for (const variant of ['clean', 'soft'] as const)
      refused(await prove(keptTokenScript('await replay(sent)'), variant), variant)
  })

  it('a target that accepts either token: the peer passing on its own token proves nothing', async t => {
    const prove = await runtimeFor(t)
    const evidence = `await replay({ ...sent, locale: '${USERS.peer.token}' })`
    refused(await prove(keptTokenScript(evidence), 'either'), 'either')
  })
})
