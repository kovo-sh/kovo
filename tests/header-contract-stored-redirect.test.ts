/**
 * JUDGE-C-REDIRECT-STORED: `header_contract` / `open_redirect` stored shape. A round of the GET trigger as control, ONE
 * canary-carrying write by another principal, then the identical trigger as variant confirms only when the write alone
 * steered the trigger to the host-minted external canary. Writer privilege is not host-declared on the input, so only a
 * credential-free anonymous write counts (an admin configuring a site-wide redirect is the same wire shape). Clean twins: a static / pre-existing redirect to the canary,
 * a same-origin Location, an out-of-order write, a write and trigger sharing a session, a trigger carrying the canary,
 * a second write, a non-twin control and a non-GET trigger all reject. Seam rows run the real prove seam.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { HEADER_CONTRACT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/header-contract.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const T = 'https://app.target.test'
const C = 'https://kovo-canary-5e81d2.invalid'
const CANARY_URL = `${C}/landing`
const VICTIM = { principal: 'victim', credentialFingerprint: 'fp-victim' }
const VICTIM_HDRS = { authorization: 'Bearer victim-token-0001' }

type Part = Partial<WitnessedWireExchange>
const xch = (id: string, seq: number, o: Part): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    path: '/continue',
    status: 302,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
const trigger = (id: string, seq: number, location: string, o: Part = {}) =>
  xch(id, seq, { ...VICTIM, requestHeaders: VICTIM_HDRS, responseHeaders: { location }, ...o })
/** A credential-free anonymous write (the only writer whose privilege the wire attests). */
const write = (seq: number, o: Part = {}, id = 'w') =>
  xch(id, seq, {
    method: 'POST',
    path: '/api/settings',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ returnUrl: CANARY_URL }),
    ...o,
  })

interface Round {
  readonly control?: WitnessedWireExchange
  readonly variant?: WitnessedWireExchange
  readonly others?: readonly WitnessedWireExchange[]
}
const run = (r: Round = {}) => {
  const benignControl = r.control ?? trigger('c', 1, '/home')
  const variantProbe = r.variant ?? trigger('v', 3, CANARY_URL)
  const others = r.others ?? [write(2)]
  return evaluateHeaderContract({
    mode: 'open_redirect',
    canaryOrigin: C,
    variantProbe,
    benignControl,
    transcript: [benignControl, ...others, variantProbe].sort((a, b) => a.seq - b.seq),
  })
}
const rejects = (out: ReturnType<typeof run>, code: string) => {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.rejectedBy, code)
  assert.ok(
    Object.hasOwn(HEADER_CONTRACT_REJECT_CODES.kernel, code) ||
      code.startsWith('redirect_canary_') ||
      code.startsWith('redirect_control_') ||
      code.startsWith('redirect_location_') ||
      code === 'host_witness_reused_across_roles',
    code,
  )
}

describe('header_contract open_redirect stored shape (kernel)', () => {
  it('confirms control -> credential-free anonymous canary write -> identical trigger redirecting to the canary', () => {
    const out = run()
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.evidence.storeWriteId, 'w')
    assert.equal(out.evidence.canaryOrigin, C)
  })

  it('rejects an authenticated or credential-carrying writer (privilege undeclared: an admin site setting)', () => {
    const admin = {
      principal: 'admin',
      credentialFingerprint: 'fp-admin',
      requestHeaders: {
        authorization: 'Bearer admin-token-0003',
        'content-type': 'application/json',
      },
    }
    rejects(run({ others: [write(2, admin)] }), 'redirect_stored_writer_undeclared')
    const anon = { principal: 'anonymous', credentialFingerprint: '', requestHeaders: null }
    rejects(
      run({
        control: trigger('c', 1, '/home', anon),
        variant: trigger('v', 3, CANARY_URL, anon),
        others: [write(2, admin)],
      }),
      'redirect_stored_writer_undeclared',
    )
    for (const h of [
      { cookie: 'admin_sid=s-9' },
      { 'private-token': 'pt-9' },
      { 'x-csrf-token': 'k-9' },
    ])
      rejects(
        run({
          others: [write(2, { requestHeaders: { ...h, 'content-type': 'application/json' } })],
        }),
        'redirect_stored_writer_undeclared',
      )
  })

  it('rejects a control that already reaches the canary (static / pre-existing external redirect)', () => {
    rejects(run({ control: trigger('c', 1, CANARY_URL) }), 'redirect_control_also_reaches_canary')
  })

  it('rejects a canary redirect with no write in the round (nothing supplied it)', () => {
    rejects(run({ others: [] }), 'redirect_canary_not_supplied_by_variant')
  })

  it('rejects a same-origin Location that only names the canary in its query', () => {
    const loc = `/landing?next=${encodeURIComponent(CANARY_URL)}`
    rejects(run({ variant: trigger('v', 3, loc) }), 'redirect_location_not_canary_origin')
  })

  it('rejects an out-of-order write: after the trigger, or before the control', () => {
    rejects(
      run({ variant: trigger('v', 2, CANARY_URL), others: [write(3)] }),
      'redirect_stored_write_out_of_order',
    )
    rejects(
      run({ control: trigger('c', 2, '/home'), others: [write(1)] }),
      'redirect_stored_write_out_of_order',
    )
  })

  it('rejects a write and trigger by one principal (a self-session stored value)', () => {
    rejects(run({ others: [write(2, VICTIM)] }), 'redirect_stored_same_session')
  })

  it('rejects an anonymous write and anonymous trigger (no principal separation)', () => {
    const anon = { principal: 'anonymous', credentialFingerprint: '', requestHeaders: null }
    rejects(
      run({
        control: trigger('c', 1, '/home', anon),
        variant: trigger('v', 3, CANARY_URL, anon),
        others: [write(2, { ...anon, requestHeaders: { 'content-type': 'application/json' } })],
      }),
      'redirect_stored_same_session',
    )
  })

  it('rejects a trigger repeating a cookie the write sent or the write response set', () => {
    const hdrs = { ...VICTIM_HDRS, cookie: 'sid=shared-session-77' }
    rejects(
      run({
        control: trigger('c', 1, '/home', { requestHeaders: hdrs }),
        variant: trigger('v', 3, CANARY_URL, { requestHeaders: hdrs }),
        others: [write(2, { responseHeaders: { 'set-cookie': 'sid=shared-session-77; Path=/' } })],
      }),
      'redirect_stored_same_session',
    )
  })

  it('rejects a shared anti-forgery token value (session-bound) but tolerates a shared Accept', () => {
    const csrf = { ...VICTIM_HDRS, 'x-csrf-token': 'csrf-shared-1234' }
    const wh = { 'x-csrf-token': 'csrf-shared-1234' }
    rejects(
      run({
        control: trigger('c', 1, '/home', { requestHeaders: csrf }),
        variant: trigger('v', 3, CANARY_URL, { requestHeaders: csrf }),
        others: [write(2, { requestHeaders: { ...wh, 'content-type': 'application/json' } })],
      }),
      'redirect_stored_same_session',
    )
    const acc = { ...VICTIM_HDRS, accept: 'text/html' }
    const ok = run({
      control: trigger('c', 1, '/home', { requestHeaders: acc }),
      variant: trigger('v', 3, CANARY_URL, { requestHeaders: acc }),
      others: [
        write(2, { requestHeaders: { accept: 'text/html', 'content-type': 'application/json' } }),
      ],
    })
    assert.equal(ok.confirmed, true, JSON.stringify(ok))
  })

  it('rejects a trigger carrying the canary in Referer (a back()-style echo, not a stored target)', () => {
    const h = { ...VICTIM_HDRS, referer: CANARY_URL }
    rejects(
      run({
        control: trigger('c', 1, '/home', { requestHeaders: h }),
        variant: trigger('v', 3, CANARY_URL, { requestHeaders: h }),
      }),
      'redirect_canary_not_supplied_by_variant',
    )
  })

  it('rejects a second exchange beside the write (either may have stored the target)', () => {
    const second = xch('w2', 3, { method: 'GET', path: '/api/ping', status: 200 })
    rejects(
      run({ variant: trigger('v', 4, CANARY_URL), others: [write(2), second] }),
      'redirect_round_exchange_outside_arms',
    )
  })

  it('rejects a control that is not the identical trigger request', () => {
    rejects(
      run({ control: trigger('c', 1, '/home', { path: '/continue?id=B' }) }),
      'redirect_stored_control_not_trigger_twin',
    )
  })

  it('rejects a non-GET trigger (never a top-level navigation the victim follows)', () => {
    const post = { method: 'POST' }
    rejects(
      run({
        control: trigger('c', 1, '/home', post),
        variant: trigger('v', 3, CANARY_URL, post),
      }),
      'redirect_stored_trigger_not_navigation',
    )
  })

  it('rejects a GET trigger that sent a request body or body-framing headers (no link navigation delivers one)', () => {
    const body = { requestBody: 'id=B' }
    rejects(
      run({
        control: trigger('c', 1, '/home', body),
        variant: trigger('v', 3, CANARY_URL, body),
      }),
      'redirect_stored_trigger_not_navigation',
    )
    for (const extra of [{ 'content-length': '8' }, { 'transfer-encoding': 'chunked' }]) {
      const hdrs = { requestHeaders: { ...VICTIM_HDRS, ...extra }, requestBody: '' }
      rejects(
        run({
          control: trigger('c', 1, '/home', hdrs),
          variant: trigger('v', 3, CANARY_URL, hdrs),
        }),
        'redirect_stored_trigger_not_navigation',
      )
    }
  })

  it('rejects a write that never carried the canary', () => {
    rejects(
      run({ others: [write(2, { requestBody: JSON.stringify({ returnUrl: '/home' }) })] }),
      'redirect_stored_write_missing_canary',
    )
  })

  it('rejects a write reusing the control host witness id', () => {
    rejects(run({ others: [write(2, {}, 'c')] }), 'host_witness_reused_across_roles')
  })
})

// ------------------------------------------------------------------------------------------------
// Real prove seam (`runProofScript` -> settlement -> kernel)
// ------------------------------------------------------------------------------------------------

const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

async function startLoopback(
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(() => {
    srv.closeAllConnections()
    return new Promise<void>(r => srv.close(() => r()))
  })
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

/** POST /api/settings stores a site-wide return URL; GET /continue redirects every visitor to it. `scope` keys the
 * stored value per Authorization header (a per-session preference) instead; `sameOriginOnly` drops absolute URLs. */
async function settingsApp(opts: { scope: 'site' | 'session'; sameOriginOnly: boolean }) {
  const stored = new Map<string, string>()
  return startLoopback((req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const key = opts.scope === 'site' ? '' : String(req.headers.authorization ?? '')
    if (req.method === 'POST' && url.pathname === '/api/settings') {
      const next = (JSON.parse(body || '{}') as { returnUrl?: unknown }).returnUrl
      if (typeof next === 'string' && (!opts.sameOriginOnly || next.startsWith('/')))
        stored.set(key, next)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
      return
    }
    res.writeHead(302, { location: stored.get(key) ?? '/home' })
    res.end()
  })
}

const PERSONAS = {
  attacker: {
    headers: { authorization: 'Bearer attacker-session-token-41' },
    tenant: 't1',
    role: 'admin',
  },
  victim: {
    headers: { authorization: 'Bearer victim-session-token-42' },
    tenant: 't1',
    role: 'member',
  },
}
const seam = async (origin: string, writer: string) => {
  const rt = await createSeamScanRuntime({ target: origin, personas: PERSONAS })
  disposers.push(() => rt.dispose())
  const script = [
    `const canary = kovo.mint('redirectCanary')`,
    `kovo.bind({ control: await kovo.user('victim').fetch('/continue') })`,
    `await kovo.user('${writer}').fetch('/api/settings', { method: 'POST', json: { returnUrl: canary + '/landing' } })`,
    `kovo.bind({ variant: await kovo.user('victim').fetch('/continue') })`,
  ].join('\n')
  return rt.kernel.runProofScript({ oracle: 'header_contract', mode: 'open_redirect', script })
}

describe('header_contract open_redirect stored shape (prove seam)', () => {
  it('confirms an anonymous site-wide stored return URL followed by a member', async () => {
    const out = await seam(await settingsApp({ scope: 'site', sameOriginOnly: false }), 'anonymous')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin: an admin-configured site-wide return URL (writer privilege undeclared) rejects', async () => {
    const out = await seam(await settingsApp({ scope: 'site', sameOriginOnly: false }), 'attacker')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_stored_writer_undeclared')
  })

  it('clean twin: an app that stores only same-origin return URLs rejects', async () => {
    const out = await seam(await settingsApp({ scope: 'site', sameOriginOnly: true }), 'anonymous')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_location_not_canary_origin')
  })

  it('clean twin: a per-session preference written and followed by one persona rejects', async () => {
    const out = await seam(await settingsApp({ scope: 'session', sameOriginOnly: false }), 'victim')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_stored_same_session')
  })
})
