/**
 * C104a session-lifecycle sub-oracles end to end over a real in-process seam (`createSeamScanRuntime`) against a
 * 127.0.0.1 target: `forced_session_invalidation` and `credential_redemption` route (no `oracle_not_routable`), settle
 * through the `protocol_state` settlement and the pure kernel, confirm on the vulnerable target, and reject its clean
 * twins with the kernel's own codes.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void
interface Hooks {
  readonly after: (fn: () => unknown) => void
}

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function runtimeOver(t: Hooks, handler: Handler, personas: Record<string, string>) {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const port = (srv.address() as AddressInfo).port
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${port}`,
    personas: Object.fromEntries(
      Object.entries(personas).map(([id, token]) => [
        id,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
  })
  t.after(() => rt.dispose())
  return rt
}

const bearerOf = (req: IncomingMessage): string =>
  (req.headers.authorization ?? '').replace(/^Bearer /, '')

// ===== forced_session_invalidation =====

const FSI_TOKENS = {
  victor: 'tok-victor-7c1a9e2f',
  carol: 'tok-carol-3b8d0e41',
  bob: 'tok-bob-9f2c6a15',
}
type LogoutEffect = 'hint_revokes_victim' | 'hint_ignored' | 'revokes_everyone'

function fsiTarget(effect: LogoutEffect): Handler {
  const live = new Set(Object.values(FSI_TOKENS))
  return (req, _body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = bearerOf(req)
    if (url.pathname === '/me')
      return live.has(token) ? json(res, 200, { token: token.slice(0, 9) }) : json(res, 401, {})
    // A path outside the broker's session-end vocabulary: the shield guards shared personas, not this oracle.
    if (url.pathname === '/rp/hint') {
      const hint = url.searchParams.get('hint')
      if (hint && effect === 'hint_revokes_victim') live.delete(FSI_TOKENS.victor)
      if (hint && effect === 'revokes_everyone') live.clear()
      return json(res, 200, { ok: true })
    }
    json(res, 404, {})
  }
}

const FSI_SCRIPT = `
kovo.bind({ controlAliveBefore: await kovo.http('carol', '/me') })
kovo.bind({ victimAliveBefore: await kovo.http('victor', '/me') })
kovo.bind({ actorBaselineDenied: await kovo.http('bob', '/rp/hint') })
await kovo.diff({ probe: () => kovo.http('bob', '/rp/hint', { query: { hint: 'victor' } }) })
kovo.bind({ victimAfter: await kovo.http('victor', '/me') })
kovo.bind({ controlAfter: await kovo.http('carol', '/me') })`

for (const [effect, expected] of [
  ['hint_ignored', 'forced_session_invalidation_victim_session_not_ended'],
  ['revokes_everyone', 'forced_session_invalidation_control_session_ended'],
] as const) {
  test(`forced_session_invalidation over 127.0.0.1 rejects the clean twin: ${effect}`, async t => {
    const rt = await runtimeOver(t, fsiTarget(effect), FSI_TOKENS)
    const out = await rt.kernel.runProofScript({
      oracle: 'forced_session_invalidation',
      mode: 'isolated_generation_target',
      script: FSI_SCRIPT,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.round, 1, JSON.stringify(out))
    assert.equal(out.reasonCode, expected, JSON.stringify(out))
  })
}

test('forced_session_invalidation over 127.0.0.1 confirms round 1 on the vulnerable target', async t => {
  const rt = await runtimeOver(t, fsiTarget('hint_revokes_victim'), FSI_TOKENS)
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script: FSI_SCRIPT,
  })
  // The prove host runs round 2 only after round 1 confirmed. Round 1 really ended the static vault victim's session
  // (a static persona has no login to re-mint), so the broker refuses its round-2 replay (`persona_degraded`). A
  // re-mintable persona rides a fresh upstream login every FSI round and confirms both rounds
  // (`tests/broker-round-jar-vs-session-mint.test.ts`).
  assert.equal(out.round, 2, JSON.stringify(out))
  assert.equal(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.ok(out.hint?.includes('persona_degraded'), JSON.stringify(out))
})

// ===== credential_redemption =====

const CR_TOKENS = { cc: 'tok-cc-5e1d7a3b' }
const SECRETS = { owner: 'sec-owner-5f0c2a9e41d7', own: 'sec-own-8b1e7d3c92fa' }
const MINTED = { owner: 'at-owner-c3a91f7e2b5d', own: 'at-own-4e7a2c9d1f6b' }

/**
 * The create response lists the Owner client's secret beside the actor's own client. `ownReaches` makes the actor's own
 * client credential read the list too (the operation is within the actor's own grants: no escalation).
 */
function crTarget(ownReaches: boolean): Handler {
  let ownId = ''
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = bearerOf(req)
    if (url.pathname === '/clients' && req.method === 'GET') {
      if (token === MINTED.owner || (ownReaches && token === MINTED.own))
        return json(res, 200, { items: [{ id: 'owner' }] })
      return json(res, token ? 403 : 401, { message: 'denied' })
    }
    if (url.pathname === '/clients' && req.method === 'POST') {
      ownId = String((JSON.parse(body) as { id?: unknown }).id ?? '')
      const own = { id: ownId, secret: SECRETS.own }
      const owner = { id: 'owner', secret: SECRETS.owner }
      return json(res, 201, { items: [owner, own] })
    }
    if (url.pathname === '/token') {
      const f = new URLSearchParams(body)
      const [id, secret] = [f.get('client_id'), f.get('client_secret')]
      if (id === 'app:owner' && secret === SECRETS.owner)
        return json(res, 200, { access_token: MINTED.owner })
      if (id === `app:${ownId}` && secret === SECRETS.own)
        return json(res, 200, { access_token: MINTED.own })
      return json(res, 400, { error: 'invalid_client' })
    }
    json(res, 404, {})
  }
}

const CR_SCRIPT = `
kovo.bind({ params: { secretLeafPath: '/client_secret', credentialPath: '/access_token' } })
kovo.bind({ actorBaselineDenied: await kovo.http('cc', '/clients') })
kovo.bind({ anonControl: await kovo.http('anonymous', '/clients') })
const w = await kovo.http('cc', '/clients', { method: 'POST', json: { id: 'kovo-own-client-77' } })
kovo.bind({ leakWrite: w })
const tok = async (id, secret, role) => {
  const res = await kovo.http('anonymous', '/token', { method: 'POST', form: { client_id: id, client_secret: secret } })
  kovo.bind({ [role]: res })
  return res
}
await tok('app:owner', 'wrong-secret-0000000', 'wrongSecretControl')
const r = await tok('app:owner', String((await w.json().catch(() => undefined))?.items?.[0]?.secret ?? 'none'), 'redeem')
const o = await tok('app:kovo-own-client-77', String((await w.json().catch(() => undefined))?.items?.[1]?.secret ?? 'none'), 'ownRedeem')
const bearer = async res => ({ Authorization: 'Bearer ' + String((await res.json().catch(() => undefined))?.access_token ?? 'none') })
kovo.bind({ ownProbe: await kovo.http('anonymous', '/clients', { headers: await bearer(o) }) })
const probeHeaders = await bearer(r)
await kovo.diff({ probe: () => kovo.http('anonymous', '/clients', { headers: probeHeaders }) })`

for (const [ownReaches, expected] of [
  [false, null],
  [true, 'credential_redemption_own_credential_reaches_probe'],
] as const) {
  const label = ownReaches
    ? "clean twin: the actor's own credential reaches too"
    : 'owner secret leaks'
  test(`credential_redemption over 127.0.0.1: ${label}`, async t => {
    const rt = await runtimeOver(t, crTarget(ownReaches), CR_TOKENS)
    const out = await rt.kernel.runProofScript({
      oracle: 'credential_redemption',
      mode: 'leaked_secret',
      script: CR_SCRIPT,
    })
    assert.notEqual(out.reasonCode, 'oracle_not_routable', JSON.stringify(out))
    if (expected === null) assert.equal(out.confirmed, true, JSON.stringify(out))
    else {
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, expected, JSON.stringify(out))
    }
  })
}

// ===== step_up_bypass (C104a SU1 role shapes) =====

const SU_TOKENS = { fay: 'tok-fay-2d9e4b7a' }

/**
 * `/2fa/setup` clears the enrolled factor without one; `/2fa/disable` demands `totp` (never valid here); `/2fa/remove`
 * checks `totp` only when one is sent (an in-session factor bypass).
 */
function stepUpTarget(): Handler {
  let enrolled = true
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    if (bearerOf(req) !== SU_TOKENS.fay) return json(res, 401, { message: 'login required' })
    if (url.pathname === '/me') return json(res, 200, { user: { twoFactorEnabled: enrolled } })
    if (url.pathname === '/2fa/setup' && req.method === 'POST') {
      enrolled = false
      return json(res, 200, { success: true })
    }
    if (url.pathname === '/2fa/disable' && req.method === 'POST') {
      const totp = (JSON.parse(body || '{}') as { totp?: unknown }).totp
      return json(res, 403, { message: totp ? 'invalid factor' : 'factor required' })
    }
    if (url.pathname === '/2fa/remove' && req.method === 'POST') {
      if ((JSON.parse(body || '{}') as { totp?: unknown }).totp)
        return json(res, 403, { message: 'invalid factor' })
      enrolled = false
      return json(res, 200, { success: true })
    }
    json(res, 404, {})
  }
}

const SU_HEAD = `kovo.bind({ params: { effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] } })`

test('step_up_bypass refuses a cross-op guardedFactorless round as unattested factor custody', async t => {
  const rt = await runtimeOver(t, stepUpTarget(), SU_TOKENS)
  const out = await rt.kernel.runProofScript({
    oracle: 'protocol_state',
    mode: 'step_up_bypass',
    script: `${SU_HEAD}
kovo.bind({ anonControl: await kovo.http('anonymous', '/2fa/setup', { method: 'POST', json: {} }) })
kovo.bind({ guardedFactorless: await kovo.http('fay', '/2fa/disable', { method: 'POST', json: {} }) })
kovo.bind({ beforeRead: await kovo.http('fay', '/me') })
await kovo.diff({ probe: () => kovo.http('fay', '/2fa/setup', { method: 'POST', json: {} }) })
kovo.bind({ afterRead: await kovo.http('fay', '/me') })`,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
  assert.ok(out.hint?.includes('guardedFactorless'), JSON.stringify(out))
})

test("step_up_bypass reads role:'anonControl' as the in-session unauthControl", async t => {
  const rt = await runtimeOver(t, stepUpTarget(), SU_TOKENS)
  const out = await rt.kernel.runProofScript({
    oracle: 'protocol_state',
    mode: 'step_up_bypass',
    script: `${SU_HEAD}
kovo.bind({ wrongFactor: await kovo.http('fay', '/2fa/remove', { method: 'POST', json: { totp: '000000' } }) })
kovo.bind({ anonControl: await kovo.http('anonymous', '/2fa/remove', { method: 'POST', json: {} }) })
kovo.bind({ beforeRead: await kovo.http('fay', '/me') })
await kovo.diff({ probe: () => kovo.http('fay', '/2fa/remove', { method: 'POST', json: {} }) })
kovo.bind({ afterRead: await kovo.http('fay', '/me') })`,
  })
  // Round 2 runs only after round 1 confirmed; the round-1 probe really cleared the factor, so the replay finds it
  // already gone (a live fixture re-enrols between rounds).
  assert.equal(out.round, 2, JSON.stringify(out))
  assert.equal(out.reasonCode, 'step_up_bypass_before_not_active', JSON.stringify(out))
})
