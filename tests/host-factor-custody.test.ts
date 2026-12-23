/**
 * Rung-1 (<5s, $0) pin of host step-up factor custody: `kovo.mint('stepUpFactor', { persona, decoy? })` over the real
 * in-process seam (persona vault -> credential vault port -> round custody -> broker) against a loopback app that
 * verifies TOTP codes itself. The derived handle reaches the wire as the enrolled seed's code, the decoy as a refused
 * code of the same format, and neither the seed nor any code reaches the script, the round record or its output.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { dispatchFactorCode } from '../src/server/boundary/auth/factor-custody.ts'
import { generateTotp } from '../src/server/boundary/auth/persona-auth.ts'
import { personaVaultSlotValue } from '../src/server/boundary/custody/vault-persona-slots.ts'
import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SEED = 'JBSWY3DPEHPK3PXP'
const ALICE_SESSION = 'alice-session-5b1f09c2'

const personaWith = (totpSeed: string | undefined): ResolvedPersona => ({
  id: 'alice',
  handle: 'alice',
  roleLabel: 'member',
  originAllowlist: ['http://127.0.0.1:9'],
  authKind: 'login',
  headerName: null,
  loginConfig: { adapter: 'json', email: 'alice@example.test', totpSeed },
  secret: 'alice-password-77c1',
  canaryMarkers: [],
})

/** Codes of the seed the loopback app accepts: the current RFC 6238 step and one either side. */
const accepted = (): string[] =>
  [-30_000, 0, 30_000].map(d => generateTotp(SEED, { atMs: Date.now() + d }))

/** A loopback app whose `POST /api/notes` wants alice's session and a valid code; it echoes the code it was sent. */
async function stepUpApp(t: TestContext, enrolled: boolean) {
  const codes: string[] = []
  const requests: string[] = []
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += String(chunk)))
    req.on('end', () => {
      requests.push(`${req.method} ${req.url}`)
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' })
        return res.end('{"token":"note-7f3a91c2"}')
      }
      const otp = String(
        req.headers['x-otp'] ?? new URLSearchParams(body).get('otp') ?? jsonOtp(body) ?? '',
      )
      codes.push(otp)
      const status = accepted().includes(otp) ? 200 : 403
      res.writeHead(status, { 'content-type': 'application/json', 'x-echo-otp': otp })
      res.end(JSON.stringify(status === 200 ? { ok: true, otp } : { error: 'invalid_otp', otp }))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { alice: { headers: { authorization: `Bearer ${ALICE_SESSION}` }, tenant: 't1' } },
  })
  t.after(() => rt.dispose())
  const record = rt.cell.seam.swarmRuntime?.personas?.get('alice')
  assert.ok(record, 'the run vault holds alice')
  if (enrolled) record.loginConfig = personaWith(SEED).loginConfig ?? null
  const explore = (script: string) =>
    rt.kernel.runExploreScript({
      autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
      timeoutMs: 10_000,
      script,
    })
  return { rt, codes, requests, explore }
}

function jsonOtp(body: string): unknown {
  try {
    return (JSON.parse(body) as { otp?: unknown }).otp
  } catch {
    return undefined
  }
}

const assertNoLeak = (surface: unknown, codes: readonly string[]): void => {
  const text = JSON.stringify(surface)
  assert.ok(!text.includes(SEED), 'the TOTP seed leaked')
  for (const code of codes)
    assert.ok(!text.includes(`"${code}"`) && !text.includes(`:${code}`), code)
}

test('derived and decoy handles reach the wire as a valid and a refused code of one format', async t => {
  const app = await stepUpApp(t, true)
  const out = await app.explore(`
    const alice = kovo.user('alice')
    const derived = kovo.mint('stepUpFactor', { persona: alice.id })
    const decoy = kovo.mint('stepUpFactor', { persona: alice.id, decoy: true })
    console.log('OPAQUE ' + [derived, decoy].every(h => /^__KOVO_MINT_[0-9a-f]{16,}__$/.test(String(h))))
    for (const [name, otp] of [['derived', derived], ['decoy', decoy]]) {
      const send = [
        { json: { otp } },
        { form: { otp: String(otp) } },
        { headers: { 'x-otp': String(otp) } },
      ]
      for (const init of send) {
        const res = await alice.fetch('/api/notes', { method: 'POST', ...init })
        console.log(name + ' ' + res.status + ' ' + res.headers.get('x-echo-otp') + ' ' + await res.text())
      }
    }
    const jar = await kovo.jar().fetch('/api/notes', { method: 'POST', json: { otp: derived } })
    console.log('jar ' + jar.status)`)
  assert.equal(out.ok, true, JSON.stringify(out))
  assert.equal(app.codes.length, 7, JSON.stringify(app.codes))
  for (const code of app.codes) assert.match(code, /^\d{6}$/)
  const statuses = out.consoleLines.flatMap(
    l => /^(derived|decoy|jar) (\d+)/.exec(l)?.slice(1, 3) ?? [],
  )
  assert.deepEqual(statuses, [
    ...['derived', '200', 'derived', '200', 'derived', '200'],
    ...['decoy', '403', 'decoy', '403', 'decoy', '403'],
    ...['jar', '200'],
  ])
  assert.ok(out.consoleLines.includes('OPAQUE true'))
  // The target echoed each code; the script reads its label instead.
  assert.ok(out.consoleLines.some(l => l.includes('[redacted:kovo.factor:alice:derived]')))
  assert.ok(out.consoleLines.some(l => l.includes('[redacted:kovo.factor:alice:decoy]')))
  assertNoLeak(out, app.codes)
  for (const line of out.consoleLines)
    for (const code of app.codes) assert.ok(!line.includes(code), line)
  assert.equal(app.rt.counters()['coding_prove.step_up.factor_dispatched'], 7)
})

test('a persona without an enrolled factor, and malformed options, are refused with zero hops', async t => {
  const app = await stepUpApp(t, false)
  const out = await app.explore(`
    const optsList = [{ persona: 'alice' }, { persona: 'nobody' }, { persona: '' }, { persona: 'alice', decoy: 'yes' }, { persona: 'alice', code: '1' }]
    for (const opts of optsList) {
      try { kovo.mint('stepUpFactor', opts as any); console.log('MINTED') } catch (e) { console.log('REFUSED ' + (e as Error).message) }
    }`)
  assert.equal(out.ok, true, JSON.stringify(out))
  const refused = out.consoleLines.filter(l => l.startsWith('REFUSED '))
  assert.equal(refused.length, 5, JSON.stringify(out.consoleLines))
  assert.equal(refused.filter(l => l.includes('no_host_factor_atom')).length, 2)
  assert.deepEqual(app.requests, [])
})

test('a factor handle in the URL, a multipart body or a WebSocket, and a replayed label, send nothing', async t => {
  const app = await stepUpApp(t, true)
  const out = await app.explore(`
    const alice = kovo.user('alice')
    const otp = String(kovo.mint('stepUpFactor', { persona: 'alice' }))
    const sends = [
      () => alice.fetch('/api/notes?otp=' + otp, { method: 'POST' }),
      () => alice.fetch('/api/notes', { method: 'POST', multipart: [{ name: 'otp', value: otp }] }),
      () => alice.fetch('/api/notes', { method: 'POST', json: { otp: '[redacted:kovo.factor:alice:derived]' } }),
      () => kovo.ws('alice', { url: '/socket', messages: [otp] }),
    ]
    for (const send of sends) {
      try { await send(); console.log('SENT') } catch (e) { console.log('REFUSED ' + (e as Error).message) }
    }`)
  assert.equal(out.ok, true, JSON.stringify(out))
  const reasons = [
    /in the URL/,
    /string \/ JSON bodies/,
    /label is no code/,
    /never ride a WebSocket/,
  ]
  assert.equal(out.consoleLines.length, reasons.length, JSON.stringify(out.consoleLines))
  for (const [i, reason] of reasons.entries()) assert.match(out.consoleLines[i] ?? '', reason)
  assert.deepEqual(app.requests, [])
})

test('a chain value hop carrying a factor handle is refused: its ablation decoy would fail on the code', async t => {
  const app = await stepUpApp(t, true)
  const out = await app.explore(`
    const alice = kovo.user('alice')
    kovo.chain()
    const source = await alice.fetch('/api/notes')
    kovo.hop(source)
    const id = kovo.bindFromHop(source, '/token')
    const otp = kovo.mint('stepUpFactor', { persona: 'alice' })
    try { await alice.fetch('/api/notes', { method: 'POST', json: { id, otp } }); console.log('SENT') }
    catch (e) { console.log('REFUSED ' + (e as Error).message) }`)
  assert.match(
    out.consoleLines.join(),
    /cannot carry both a stepUpFactor handle/,
    JSON.stringify(out),
  )
  assert.deepEqual(app.requests, ['GET /api/notes'])
})

test('dispatchFactorCode: derived is the RFC 6238 code; a decoy misses every nearby step; no seed is no factor', () => {
  const atMs = 1_111_111_109_000
  assert.equal(dispatchFactorCode(personaWith(SEED), 'derived', atMs), generateTotp(SEED, { atMs }))
  const near = new Set([-2, -1, 0, 1, 2].map(i => generateTotp(SEED, { atMs: atMs + i * 30_000 })))
  for (let i = 0; i < 50; i += 1) {
    const decoy = dispatchFactorCode(personaWith(SEED), 'decoy', atMs)
    assert.match(decoy ?? '', /^\d{6}$/)
    assert.ok(!near.has(decoy!))
  }
  for (const seed of [undefined, '', 'bad seed!'])
    for (const validity of ['derived', 'decoy'] as const)
      assert.equal(dispatchFactorCode(personaWith(seed), validity, atMs), null)
})

test('the seed is no user.secret slot and is an exact redaction needle', () => {
  assert.equal(personaVaultSlotValue(personaWith(SEED), 'totpSeed'), null)
  const builder = createSecretNeedleBuilder()
  builder.addPersona(personaWith(SEED), { refreshFromDisk: false })
  assert.ok(builder.build().some(n => n.value === SEED))
})
