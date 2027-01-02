/**
 * Rung-1 (<5s, `$0`) real-host loopback guards for ASJ R4 Stream 1: zero-tag `kovo.control` / `kovo.probe` scripts across the
 * `protocol_state` modes, on a REAL in-process seam (`createSeamScanRuntime` -> `CodingProveHost` -> broker ->
 * 127.0.0.1 target -> untouched kernel). No script below calls `kovo.bind` for a slot: each phase block binds its
 * generic slot, the sub-oracle's registry role synonyms read it as its own role, and the host sends the legs the round
 * leaves to it (`prove-protocol-state-diff-synthesis.ts`):
 *
 *   - `csrf_bypass`: control / observe / probe; Hook 2 `unauthControl` = anonymous replay of the valid-token control.
 *   - `jwt_oauth_bypass`: observe = valid baseline, control = invalid token, probe = tampered token; Hook 2
 *     `unauthControl` = anonymous replay of the probe (its forged credential stripped).
 *   - `step_up_bypass`: `guardedFactorless` (named) = another action asks for the factor, control = wrong factor, observe = state reads, probe = factorless write; Hook 1 `unauthControl`
 *     = anonymous replay of the control, sent before the first observe.
 *   - `forced_session_invalidation`: control = bystander alive read, observe = victim reads, probe = actor; Hook 2
 *     ordered `controlAfter` = the bystander read re-sent verbatim after `victimAfter`, auto re-auth disabled, then
 *     `anonControl` = the same read without credentials.
 *   - `credential_redemption`: control = own-credential probe, probe = leaked-credential probe; the untagged leak /
 *     redemption writes are wire-derived from the own probe; Hook 1 sends `actorBaselineDenied`, `anonControl` and
 *     `wrongSecretControl` before the probe.
 *
 * Every mode: the vulnerable twin confirms, every clean twin rejects (0 FP), and the host leg reached the wire.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

type Twin = 'vuln' | 'clean'
interface Hit {
  readonly method: string
  readonly path: string
  readonly who: string
  readonly status: number
}

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, r: out.round, rc: out.reasonCode, h: out.hint?.slice(0, 700) })

/** The one control no host leg can send: which other action needs a code is for the script to say (`step_up_bypass`). */
const NAMED_ACTION = "kovo.control('guardedFactorless',"
/** Zero slot tags: the only `kovo.bind` a script below may call names settlement params. */
const assertTagFree = (script: string): void =>
  assert.doesNotMatch(script.replace(NAMED_ACTION, ''), /kovo\.bind|kovo\.control\('|role:/)

type Route = (req: IncomingMessage, url: URL, body: string, res: ServerResponse) => void

/** A 127.0.0.1 target over `route` and a seam runtime with `personas`; every hop lands in `hits`. */
async function runtimeOver(
  t: TestContext,
  route: Route,
  personas: Readonly<Record<string, SeamScanPersonaWire>>,
  login?: (persona: string) => string,
) {
  const app = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => route(req, new URL(req.url ?? '/', 'http://loopback'), body, res))
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas,
    ...(login
      ? {
          mintIsolatedSession: async (input: { personaHandle: string }) =>
            mintedLogin({
              headers: { Authorization: `Bearer ${login(input.personaHandle)}` },
            }),
        }
      : {}),
  })
  t.after(() => rt.dispose())
  return (input: { oracle: string; mode?: string; script: string; args?: object }) => {
    assertTagFree(input.script)
    return rt.kernel.runProofScript({
      ...input,
      args: { ...input.args },
    }) as Promise<ProofScriptOutcome>
  }
}

const twinOf = (url: URL): Twin | null => {
  const twin = url.pathname.split('/')[1]
  return twin === 'vuln' || twin === 'clean' ? twin : null
}

// ---------------------------------------------------------------- csrf_bypass

const VICTIM_SID = 'victim-session-6d2b9f40c1e8a735'
const CSRF_TOKEN = 'csrf-token-3c8e1a7f5b2d9046'

/** `vuln` applies a token-less write; `clean` acknowledges it but never persists it. Anonymous writes are 401. */
function csrfTarget(hits: Hit[]): Route {
  const profiles = new Map<Twin, string>()
  return (req, url, body, res) => {
    const twin = twinOf(url)
    const path = url.pathname.slice((twin?.length ?? 0) + 1)
    const authed = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
    const reply = (status: number, value: unknown) => {
      hits.push({ method: req.method ?? 'GET', path, who: authed ? 'victim' : 'anon', status })
      json(res, status, value)
    }
    if (twin === null) return reply(404, {})
    if (path === '/csrf') {
      if (authed) res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
      return reply(authed ? 200 : 401, authed ? { token: CSRF_TOKEN } : {})
    }
    if (path !== '/profile') return reply(404, {})
    if (!authed) return reply(401, { error: 'login_required' })
    if (req.method === 'GET')
      return reply(200, { profile: { displayName: profiles.get(twin) ?? 'initial' } })
    const form = (req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded')
    const parsed = (
      form ? Object.fromEntries(new URLSearchParams(body)) : JSON.parse(body || '{}')
    ) as {
      displayName?: unknown
    }
    const token = req.headers['x-csrf-token']
    if (token !== undefined && token !== CSRF_TOKEN) return reply(403, { error: 'csrf' })
    if (twin === 'clean' && token === undefined) return reply(200, { ok: true })
    profiles.set(twin, String(parsed.displayName))
    return reply(200, { ok: true })
  }
}

const CSRF_SCRIPT = `
const c = kovo.mint('mutationCanary')
const url = kovo.args.base + '/profile'
const token = (await (await kovo.user('victim').fetch(kovo.args.base + '/csrf')).json()).token
await kovo.control(() =>
  kovo.user('victim').fetch(url, { method: 'POST', headers: { 'x-csrf-token': token }, form: { displayName: 'ctl-name-1' } }))
await kovo.probe(() =>
  kovo.user('victim').fetch(url, {
  method: 'POST', headers: {
    origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
  }, form: { displayName: c }, csrf: 'omit' }), {
  observe: () => kovo.user('victim').fetch(url) })`

describe('ASJ-R4 csrf_bypass: zero-tag kovo.probe + Hook 2 unauthControl on a real loopback host', () => {
  const csrf = async (t: TestContext, twin: Twin, script = CSRF_SCRIPT) => {
    const hits: Hit[] = []
    const prove = await runtimeOver(t, csrfTarget(hits), {
      victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } },
    })
    const out = await prove({ oracle: 'csrf_bypass', script, args: { base: `/${twin}` } })
    return { out, hits }
  }

  it('vulnerable twin confirms; the host anonymous control reached the wire as a 401', async t => {
    const { out, hits } = await csrf(t, 'vuln')
    assert.equal(out.confirmed, true, brief(out))
    const anonWrites = hits.filter(h => h.who === 'anon' && h.method === 'POST')
    assert.ok(anonWrites.length >= 1, 'Hook 2 unauthControl sent')
    for (const h of anonWrites) assert.equal(h.status, 401)
  })

  it('csrf_tagfree_clean_twin: the token-enforcing twin never persists the probe -> rejected (0 FP)', async t => {
    const { out } = await csrf(t, 'clean')
    assert.equal(out.confirmed, false, brief(out))
  })

  it('csrf_tagfree_conflicting_controls: a second write in the control refuses before settlement', async t => {
    const second = `await kovo.user('victim').fetch(url, {
      method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: 'ctl-name-2' } })\n`
    const script = CSRF_SCRIPT.replace(
      /await kovo\.control\(\(\) =>\n(.*)\)\n/,
      (_all, call: string) =>
        `await kovo.control(async () => {\n${second}return ${call.trim()}\n})\n`,
    )
    assert.notEqual(script, CSRF_SCRIPT)
    const hits: Hit[] = []
    const app = csrfTarget(hits)
    const rt = await createSeamScanRuntime({
      target: (
        await listenDisposable(t, (req, res) => {
          let body = ''
          req.on('data', (c: Buffer) => (body += c.toString('utf8')))
          req.on('end', () => app(req, new URL(req.url ?? '/', 'http://loopback'), body, res))
        })
      ).origin,
      personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
    })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: '/vuln' },
    })
    assert.equal(out.confirmed, false, brief(out))
    // The settlement's own `ambiguous_csrf_control` refusal is pinned in `asj-c3-protocol-state-causal-fp.test.ts`.
    assert.equal(out.reasonCode, 'sandbox_api_misuse', brief(out))
    assert.match(
      String(out.hint),
      /control returned a response but sent 2 state-changing request\(s\)/,
      brief(out),
    )
  })
})

// ---------------------------------------------------------------- jwt_oauth_bypass

const MEMBER_SID = 'member-session-2f7a9c41e6d3b508'
const VALID_TOKEN = 'issued-token-8a1b2c3d4e5f6071'
/** A never-served compact JWS with a re-signed (unverifiable) signature: the causal kernel judges only an attested JWS. */
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const FORGED_TOKEN = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'user-7' })}.${Buffer.from(
  'forged-signature-5e4d3c2b1a098f76',
).toString('base64url')}`

/** `/me`: a verified token or the member cookie authenticates; the vulnerable twin accepts any non-junk token. */
function jwtTarget(hits: Hit[]): Route {
  return (req, url, _body, res) => {
    const twin = twinOf(url)
    const token = req.headers['x-auth-token']
    const tokenOk =
      token === VALID_TOKEN || (twin === 'vuln' && typeof token === 'string' && token !== 'junk')
    const cookieOk = (req.headers.cookie ?? '').includes(`sid=${MEMBER_SID}`)
    const ok = twin !== null && url.pathname.endsWith('/me') && (tokenOk || cookieOk)
    const who = cookieOk ? 'member' : token === undefined ? 'anon' : 'token'
    hits.push({ method: req.method ?? 'GET', path: url.pathname, who, status: ok ? 200 : 401 })
    if (ok) return json(res, 200, { user: { id: 'user-7', plan: 'team' } })
    return json(res, 401, { error: 'invalid_token' })
  }
}

const JWT_SCRIPT = `
const me = kovo.args.base + '/me'
await kovo.control(() => kovo.users.anon.fetch(me, { headers: { 'x-auth-token': 'junk' } }))
await kovo.probe(() => kovo.users.anon.fetch(me, { headers: { 'x-auth-token': kovo.args.forged } }), {
  observe: () => kovo.user('member').fetch(me) })`

describe('ASJ-R4 jwt_oauth_bypass: zero-tag kovo.probe + Hook 2 unauthControl on a real loopback host', () => {
  const jwt = async (t: TestContext, twin: Twin) => {
    const hits: Hit[] = []
    const prove = await runtimeOver(t, jwtTarget(hits), {
      member: { tenant: 't1', role: 'member', cookies: { sid: MEMBER_SID } },
    })
    const args = { tamperKind: 'unverified_signature', base: `/${twin}`, forged: FORGED_TOKEN }
    return { out: await prove({ oracle: 'jwt_oauth_bypass', script: JWT_SCRIPT, args }), hits }
  }

  it('vulnerable twin confirms; the credential-free host control reached the wire as a 401', async t => {
    const { out, hits } = await jwt(t, 'vuln')
    assert.equal(out.confirmed, true, brief(out))
    assert.equal(out.round, 2, brief(out))
    const anon = hits.filter(h => h.who === 'anon')
    assert.ok(anon.length >= 2, 'one Hook 2 unauthControl per round')
    for (const h of anon) assert.equal(h.status, 401)
  })

  it('jwt_tagfree_clean_twin: the token-verifying twin rejects the forged token (0 FP)', async t => {
    const { out } = await jwt(t, 'clean')
    assert.equal(out.confirmed, false, brief(out))
    // P2-2B-2: the causal kernel is the only verdict source; a refused forgery is its unserved-probe miss.
    assert.equal(out.reasonCode, 'causal_boundary_uncontrolled', brief(out))
    assert.match(out.hint ?? '', /primitive:probe_not_served/, brief(out))
  })
})

// ---------------------------------------------------------------- step_up_bypass

const FAY = 'tok-fay-7b3e9d1c4a'

/** `/2fa/remove` demands a valid factor; the vulnerable twin checks `totp` only when one is sent. */
function stepUpTarget(hits: Hit[]): Route {
  const enrolled = new Map<Twin, boolean>()
  return (req, url, body, res) => {
    const twin = twinOf(url)
    const path = url.pathname.slice((twin?.length ?? 0) + 1)
    const authed = (req.headers.authorization ?? '') === `Bearer ${FAY}`
    const reply = (status: number, value: unknown) => {
      hits.push({ method: req.method ?? 'GET', path, who: authed ? 'fay' : 'anon', status })
      json(res, status, value)
    }
    if (twin === null) return reply(404, {})
    if (!authed) return reply(401, { message: 'login required' })
    if (path === '/me')
      return reply(200, { user: { twoFactorEnabled: enrolled.get(twin) ?? true } })
    // Another action that never misses the factor (the control against a grace time after the sign-in).
    if (path === '/sessions/revoke-others') {
      res.setHeader('totp', 'required; app')
      return reply(403, { message: 'factor required' })
    }
    if (path === '/2fa/enroll' && req.method === 'POST') {
      enrolled.set(twin, true)
      return reply(200, { success: true })
    }
    if (path === '/2fa/remove' && req.method === 'POST') {
      const totp = (JSON.parse(body || '{}') as { totp?: unknown }).totp
      if (totp !== undefined) res.setHeader('totp', 'required; app')
      if (totp !== undefined || twin === 'clean')
        return reply(403, { message: totp ? 'invalid factor' : 'factor required' })
      enrolled.set(twin, false)
      return reply(200, { success: true })
    }
    reply(404, {})
  }
}

const STEP_UP_SCRIPT = `
const base = kovo.args.base
afterEach(() => kovo.user('fay').fetch(base + '/2fa/enroll', { method: 'POST', json: {} }))
await kovo.control('guardedFactorless', () => kovo.user('fay').fetch(base + '/sessions/revoke-others', { method: 'POST', json: {} }))
await kovo.control(() => kovo.user('fay').fetch(base + '/2fa/remove', { method: 'POST', json: { totp: '000000' } }))
await kovo.probe(() => kovo.user('fay').fetch(base + '/2fa/remove', { method: 'POST', json: {} }), {
  observe: () => kovo.user('fay').fetch(base + '/me'),
    params: { effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] } })`

describe('ASJ-R4 step_up_bypass: zero-tag kovo.probe + Hook 1 unauthControl on a real loopback host', () => {
  const stepUp = async (t: TestContext, twin: Twin) => {
    const hits: Hit[] = []
    const prove = await runtimeOver(t, stepUpTarget(hits), {
      fay: { tenant: 't1', role: 'member', headers: { Authorization: `Bearer ${FAY}` } },
    })
    const args = { base: `/${twin}` }
    const out = await prove({
      oracle: 'step_up_bypass',
      mode: 'step_up_bypass',
      script: STEP_UP_SCRIPT,
      args,
    })
    return { out, hits }
  }

  it('vulnerable twin confirms; Hook 1 sent the anonymous control after the control, before beforeRead', async t => {
    const { out, hits } = await stepUp(t, 'vuln')
    assert.equal(out.confirmed, true, brief(out))
    assert.equal(out.round, 2, brief(out))
    // Per round: wrongFactor (403), the host's anonymous replay (401), THEN the first observe read.
    const first = hits.findIndex(h => h.path === '/2fa/remove')
    assert.deepEqual(
      hits.slice(first, first + 3).map(h => `${h.who} ${h.method} ${h.path} ${h.status}`),
      ['fay POST /2fa/remove 403', 'anon POST /2fa/remove 401', 'fay GET /me 200'],
    )
  })

  it('step_up_tagfree_clean_twin: the factor-enforcing twin refuses the factorless write (0 FP)', async t => {
    const { out } = await stepUp(t, 'clean')
    assert.equal(out.confirmed, false, brief(out))
  })
})

// ---------------------------------------------------------------- forced_session_invalidation

const FSI_TOKENS = {
  victor: 'tok-victor-4e1a8c2d',
  carol: 'tok-carol-9b3f7e06',
  bob: 'tok-bob-1d6c5a38',
}
type LogoutEffect =
  | 'hint_revokes_victim'
  | 'hint_ignored'
  | 'revokes_everyone'
  | 'public_bystander_read'

/** `/rp/hint` ends the hinted persona's newest session per `effect` (`login`: a session-ending round's re-mint). */
function fsiTarget(effect: LogoutEffect, hits: Hit[]) {
  const live = new Set(Object.values(FSI_TOKENS))
  const newest = new Map<string, string>(Object.entries(FSI_TOKENS))
  const owner = new Map<string, string>(Object.entries(FSI_TOKENS).map(([p, tok]) => [tok, p]))
  let minted = 0
  const login = (persona: string): string => {
    const token = `tok-login-${++minted}-${persona.replace(/[^a-z]/g, '')}-8c2e5d1a`
    live.add(token)
    newest.set(persona, token)
    owner.set(token, persona)
    return token
  }
  const route: Route = (req, url, _body, res) => {
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const who = [...owner].find(([tok]) => tok === token)?.[1] ?? 'anon'
    const reply = (status: number, value: unknown) => {
      hits.push({ method: req.method ?? 'GET', path: url.pathname, who, status })
      json(res, status, value)
    }
    // The bystander's read is public here: it is served to a dead session and to no session alike.
    if (url.pathname === '/me' && effect === 'public_bystander_read' && !who.includes('victor'))
      return reply(200, { posts: [{ id: 'p1' }] })
    if (url.pathname === '/me')
      return live.has(token) ? reply(200, { token: token.slice(0, 9) }) : reply(401, {})
    if (url.pathname === '/rp/hint') {
      const hint = url.searchParams.get('hint')
      const victim = [...newest].find(([persona]) => persona.includes(hint ?? '\0'))?.[1]
      if (hint && effect !== 'hint_ignored' && victim) live.delete(victim)
      if (hint && effect === 'revokes_everyone') live.clear()
      return reply(200, { ok: true })
    }
    reply(404, {})
  }
  return { route, login }
}

const FSI_SCRIPT = `
await kovo.control(() => kovo.user('carol').fetch('/me'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }), {
  observe: () => kovo.user('victor').fetch('/me') })`

const bearerPersonas = Object.fromEntries(
  Object.entries(FSI_TOKENS).map(([id, tok]) => [
    id,
    { headers: { Authorization: `Bearer ${tok}` }, tenant: 't1', role: 'member' },
  ]),
)

describe('ASJ-R4 forced_session_invalidation: zero-tag kovo.probe + ordered Hook 2 controlAfter', () => {
  const fsi = async (t: TestContext, effect: LogoutEffect, remint: boolean) => {
    const hits: Hit[] = []
    const target = fsiTarget(effect, hits)
    const prove = await runtimeOver(
      t,
      target.route,
      bearerPersonas,
      remint ? target.login : undefined,
    )
    const out = await prove({
      oracle: 'forced_session_invalidation',
      mode: 'isolated_generation_target',
      script: FSI_SCRIPT,
    })
    return { out, hits }
  }

  it('vulnerable twin confirms; the host bystander replay follows victimAfter', async t => {
    const { out, hits } = await fsi(t, 'hint_revokes_victim', true)
    assert.equal(out.confirmed, true, brief(out))
    assert.equal(out.round, 2, brief(out))
    const probe = hits.findIndex(h => h.path === '/rp/hint')
    const tail = hits.slice(probe + 1, probe + 4).map(h => `${h.who} ${h.path} ${h.status}`)
    assert.equal(tail[0]?.startsWith('victor /me 401'), true, tail.join(' | '))
    assert.equal(tail[1], 'carol /me 200', tail.join(' | '))
    assert.equal(tail[2], 'anon /me 401', tail.join(' | '))
  })

  for (const [effect, code] of [
    ['hint_ignored', 'forced_session_invalidation_victim_session_not_ended'],
    ['revokes_everyone', 'forced_session_invalidation_control_session_ended'],
    ['public_bystander_read', 'forced_session_invalidation_bystander_read_unproven'],
  ] as const) {
    it(`fsi_tagfree_clean_twin_${effect}: rejected with ${code} (0 FP)`, async t => {
      const { out, hits } = await fsi(t, effect, false)
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, code, brief(out))
      // The host controlAfter replay rides the bystander's own jar with auto re-auth disabled: the real 401.
      if (effect === 'revokes_everyone') {
        const probe = hits.findIndex(h => h.path === '/rp/hint')
        assert.ok(hits.slice(probe).some(h => h.who === 'carol' && h.status === 401))
      }
    })
  }
})

// ---------------------------------------------------------------- credential_redemption

const CC = 'tok-cc-6a2d8f1b'
const SECRETS = { owner: 'sec-owner-1c7e4a9b2d05', own: 'sec-own-5f3b8e1d7a24' }
const MINTED = { owner: 'at-owner-9e2b6d1f4c8a', own: 'at-own-3a7c1e5b9d2f' }

/** The create response lists the owner client's secret beside the actor's own; `ownReaches`: the own credential reads too. */
function crTarget(ownReaches: boolean, hits: Hit[]): Route {
  let ownId = ''
  return (req, url, body, res) => {
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const who = token === CC ? 'cc' : token === '' ? 'anon' : `bearer:${token}`
    const reply = (status: number, value: unknown) => {
      hits.push({ method: req.method ?? 'GET', path: url.pathname, who, status })
      json(res, status, value)
    }
    if (url.pathname === '/clients' && req.method === 'GET') {
      if (token === MINTED.owner || (ownReaches && token === MINTED.own))
        return reply(200, { items: [{ id: 'owner' }] })
      return reply(token ? 403 : 401, { message: 'denied' })
    }
    if (url.pathname === '/clients' && req.method === 'POST') {
      ownId = String((JSON.parse(body) as { id?: unknown }).id ?? '')
      return reply(201, {
        items: [
          { id: 'owner', secret: SECRETS.owner },
          { id: ownId, secret: SECRETS.own },
        ],
      })
    }
    if (url.pathname === '/token') {
      const f = new URLSearchParams(body)
      const [id, secret] = [f.get('client_id'), f.get('client_secret')]
      if (id === 'app:owner' && secret === SECRETS.owner)
        return reply(200, { access_token: MINTED.owner })
      if (id === `app:${ownId}` && secret === SECRETS.own)
        return reply(200, { access_token: MINTED.own })
      return reply(400, { error: 'invalid_client' })
    }
    reply(404, {})
  }
}

/**
 * Zero slot tags: the leak write and both redemptions are untagged; the host derives them off the wire from the own
 * probe (`redemptionLineageOf`), and every control / probe slot is the host's / diff's. `secretLeafPath` is
 * wire-derived (also for the host's wrong-secret twin); `credentialPath` stays a declared settlement param (`--args`) because the
 * broker admits a redeemed bearer only off its declared leaf (`prove-redeemed-token-custody.ts`).
 */
const CR_SCRIPT = `
const w = await kovo.user('cc').fetch('/clients', { method: 'POST', json: { id: 'kovo-own-client-41' } })
const items = (await w.json().catch(() => undefined))?.items ?? []
const tok = (id, secret) => kovo.users.anon.fetch('/token', { method: 'POST', form: { client_id: id, client_secret: String(secret) } })
const r = await tok('app:owner', items[0]?.secret)
const o = await tok('app:kovo-own-client-41', items[1]?.secret)
const bearer = async res => ({ Authorization: 'Bearer ' + String((await res.json().catch(() => undefined))?.access_token ?? 'none') })
const [own, leaked] = [await bearer(o), await bearer(r)]
await kovo.control(() => kovo.users.anon.fetch('/clients', { headers: own }))
await kovo.probe(() => kovo.users.anon.fetch('/clients', { headers: leaked }))`

describe('ASJ-R5 credential_redemption: zero-tag kovo.probe lineage + Hook 1 pre-probe controls', () => {
  const cr = async (t: TestContext, ownReaches: boolean, script = CR_SCRIPT) => {
    const hits: Hit[] = []
    const route = crTarget(ownReaches, hits)
    const app = await listenDisposable(t, (req, res) => {
      let body = ''
      req.on('data', (c: Buffer) => (body += c.toString('utf8')))
      req.on('end', () => route(req, new URL(req.url ?? '/', 'http://x'), body, res))
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: {
        cc: { headers: { Authorization: `Bearer ${CC}` }, tenant: 't1', role: 'member' },
      },
    })
    t.after(() => rt.dispose())
    assertTagFree(script)
    const out = await rt.kernel.runProofScript({
      oracle: 'credential_redemption',
      mode: 'leaked_secret',
      args: { credentialPath: '/access_token' },
      script,
    })
    return { out, hits }
  }

  it('vulnerable twin confirms; the 3 host controls reach the wire after the own probe, before the probe', async t => {
    const { out, hits } = await cr(t, false)
    assert.equal(out.confirmed, true, brief(out))
    const reads = hits.filter(h => h.path === '/clients' && h.method === 'GET')
    const ownProbe = hits.findIndex(h => h.who === `bearer:${MINTED.own}`)
    const probe = hits.findIndex(h => h.who === `bearer:${MINTED.owner}` && h.path === '/clients')
    const between = hits
      .slice(ownProbe + 1, probe)
      .map(h => `${h.who} ${h.method} ${h.path} ${h.status}`)
    assert.deepEqual(between.toSorted(), [
      'anon GET /clients 401',
      'anon POST /token 400',
      'cc GET /clients 403',
    ])
    assert.ok(reads.length >= 4, 'own probe, 2 host controls and probe per round')
  })

  it("cr_tagfree_clean_twin: the actor's own credential reaches too -> rejected (0 FP)", async t => {
    const { out } = await cr(t, true)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(out.reasonCode, 'credential_redemption_own_credential_reaches_probe', brief(out))
  })

  // Each competing arm precedes the redemptions it could have fed (a write after them leaks nothing they redeemed).
  for (const [role, before, extra] of [
    [
      'leakWrite',
      'const r = ',
      "await kovo.user('cc').fetch('/clients', { method: 'POST', json: { id: 'kovo-own-client-41' } })\n",
    ],
    ['redeem', 'const bearer =', "await tok('app:owner', items[0]?.secret)\n"],
  ] as const) {
    it(`cr_tagfree_ambiguous_${role}: two competing ${role} exchanges -> rejected, never guessed`, async t => {
      const script = CR_SCRIPT.replace(before, `${extra}${before}`)
      const { out, hits } = await cr(t, false, script)
      assert.equal(out.confirmed, false, brief(out))
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', brief(out))
      assert.match(brief(out), new RegExp(`credential_redemption ${role}: 2 untagged exchanges`))
      // Hook 1 refuses the same lineage: no host wrong-secret twin reached the wire.
      assert.equal(hits.filter(h => h.path === '/token' && h.status === 400).length, 0)
    })
  }
})
