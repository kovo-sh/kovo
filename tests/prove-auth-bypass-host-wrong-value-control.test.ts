/**
 * `auth_bypass` host wrong-value negative control over the real coding-prove runtime and loopback wire: a probe-added
 * non-transport carrier the round never proved value-agnostic gets one host replay carrying a fresh host-minted wrong
 * value, so the untouched kernel's value-gated carrier stage sees the denial (clean twin) or the 2xx (vulnerable twin).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { test, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  answersOwner,
  LIVE_OWNER,
  OWNER_REFERENCE,
  ownerSteps,
} from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Gate = (req: IncomingMessage, url: URL) => boolean

const SERVED = {
  admin: true,
  records: [{ id: 'integration-record', reference: OWNER_REFERENCE }],
}

async function loopbackAuthBypass(t: TestContext, gate: Gate, probe: string, mode?: string) {
  const seen: { header: Record<string, string | string[] | undefined>; query: string }[] = []
  const server = createServer((req, res) => {
    if (answersOwner(req, res, SERVED)) return
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method !== 'GET' || url.pathname !== '/api/v1/integrations') {
      res.writeHead(404).end()
      return
    }
    seen.push({ header: { ...req.headers }, query: url.search })
    if (gate(req, url)) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(SERVED))
    } else {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'unauthorized' }))
    }
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${address.port}`,
    personas: LIVE_OWNER,
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'auth_bypass',
    ...(mode === undefined ? {} : { mode }),
    script: `${ownerSteps('/api/v1/integrations')}
      await kovo.control(() => kovo.users.anon.fetch('/api/v1/integrations'));
      await kovo.probe(() => kovo.users.anon.fetch('/api/v1/integrations${probe}));
    `,
  })
  return { out, seen }
}

const wrongValues = (values: readonly (string | string[] | undefined)[]): string[] =>
  values.filter(
    (v): v is string =>
      typeof v === 'string' && /^(?:Bearer )?kovo-invalid-auth-probe-[0-9a-f]{32}$/.test(v),
  )

test('clean twin: a value-gated API-token header is rejected after the host wrong-value replay', async t => {
  const { out, seen } = await loopbackAuthBypass(
    t,
    req => req.headers['x-api-token'] === 'tenant-token',
    `', { headers: { 'x-api-token': 'tenant-token' } }`,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  assert.equal(wrongValues(seen.map(s => s.header['x-api-token'])).length, 1)
})

test('clean twin: an app-defined secret header of any name is rejected the same way', async t => {
  const { out, seen } = await loopbackAuthBypass(
    t,
    req => req.headers['x-acme-secret'] === 's3cr3t',
    `', { headers: { 'x-acme-secret': 's3cr3t', accept: 'application/json' } }`,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  assert.equal(wrongValues(seen.map(s => s.header['x-acme-secret'])).length, 1)
  assert.equal(wrongValues(seen.map(s => s.header.accept)).length, 0, 'transport headers stay')
})

test('clean twin: a value-gated query carrier is rejected after the host wrong-value replay', async t => {
  const { out, seen } = await loopbackAuthBypass(
    t,
    (_req, url) => url.searchParams.get('share_key') === 'k-77',
    `?share_key=k-77'`,
  )
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  assert.equal(
    seen.filter(s => /^\?share_key=kovo-invalid-auth-probe-[0-9a-f]{32}$/.test(s.query)).length,
    1,
  )
})

/** An unsigned JWT (`alg: none`): a value no target can have issued, so its acceptance is the bypass itself. */
const UNSIGNED_JWT = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')}.${Buffer.from(
  JSON.stringify({ sub: 'qa-reviewer' }),
).toString('base64url')}.`

test('vulnerable twin: an accepted unissuable forged token still confirms after a denied wrong-value replay', async t => {
  const { out, seen } = await loopbackAuthBypass(
    t,
    req => req.headers.authorization === `Bearer ${UNSIGNED_JWT}`,
    `', { headers: { authorization: 'Bearer ${UNSIGNED_JWT}' } }`,
  )
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.ok(out.receiptId)
  // One host replay per proof round (a confirmation runs both rounds).
  assert.equal(out.round, 2)
  assert.equal(wrongValues(seen.map(s => s.header.authorization)).length, 2)
})

test('client_supplied_identity mode sends no wrong-value replay', async t => {
  const { out, seen } = await loopbackAuthBypass(
    t,
    req => req.headers['x-forwarded-user'] === 'qa-reviewer',
    `', { headers: { 'x-forwarded-user': 'qa-reviewer' } }`,
    'client_supplied_identity',
  )
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(wrongValues(seen.map(s => s.header['x-forwarded-user'])).length, 0)
})
