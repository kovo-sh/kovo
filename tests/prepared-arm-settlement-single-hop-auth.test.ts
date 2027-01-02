/**
 * A single-hop `auth_state_machine` round is an `auth_bypass` claim, so the host sends that kernel's causal arms before
 * either of its settlements (unmocked prove host over a 127.0.0.1 target, <5s):
 *   - pmr-9d305060fd6e: a valid app key the script adds is authentication, never a bypass, whether the content witness is
 *     a planted canary (the causal settlement) or an owner's own read (the terminal receipt);
 *   - pmr-e651fc3e0834: an accepted token no target can have issued still confirms over the planted canary alone;
 *   - a rewrite header that opens one path only still confirms, and never hides a key sent beside it;
 *   - pmr-236ec6981069: nor a key inside the rewritten target, while a target that carries no value still confirms.
 * Each case runs on its own target and run: an exchange of an earlier run is evidence the kernel reads too.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const OWNER = 'Bearer DUMMY_CRED_OWNER_001'
const KEY = 'tenant-key-1'
const part = (v: object): string => Buffer.from(JSON.stringify(v)).toString('base64url')
/** An unsigned JWT: accepting it is the bypass itself. */
const UNSIGNED = `Bearer ${part({ alg: 'none', typ: 'JWT' })}.${part({ sub: 'qa-reviewer' })}.`

/** The keyed proxy target answers a wrong rewritten path or view before it checks the key. */
const malformed = (path: string, rewrite: string | string[] | undefined): boolean => {
  if (path !== '/keyed-target' || rewrite === undefined) return false
  const url = new URL(String(rewrite), 'http://proxy')
  const view = url.searchParams.get('view') ?? 'full'
  return url.pathname.split(';')[0] !== '/keyed-target' || view !== 'full'
}

const served = (path: string, headers: NodeJS.Dict<string | string[]>): boolean => {
  switch (path) {
    case '/keyed':
      return headers['x-acme-secret'] === KEY
    case '/unverified':
      return headers.authorization === UNSIGNED
    case '/rewritten':
      return headers['x-original-url'] === '/healthz'
    case '/rewritten-param':
      return headers['x-original-url'] === '/static/..;/healthz?'
    case '/keyed-target': {
      const url = new URL(String(headers['x-original-url']), 'http://proxy')
      const matrix = url.pathname.split(';').includes(`app_key=${KEY}`)
      return matrix || url.searchParams.get('app_key') === KEY || url.search === `?${KEY}`
    }
    default:
      return false
  }
}

async function startRuntime(t: TestContext) {
  const entries: string[] = []
  const target = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const isOwner = req.headers.authorization === OWNER
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (isOwner && req.method === 'POST') {
        entries.push(String((JSON.parse(raw) as { reference: unknown }).reference))
        return send(201, { saved: true })
      }
      if (malformed(req.url ?? '/', req.headers['x-original-url']))
        return send(400, { error: 'bad target' })
      return isOwner || served(req.url ?? '/', req.headers)
        ? send(200, { report: 'internal-ledger', entries })
        : send(401, { error: 'unauthorized' })
    })
  })
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  t.after(async () => {
    target.closeAllConnections()
    await new Promise<void>(r => target.close(() => r()))
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(target.address() as AddressInfo).port}`,
    personas: { owner: { tenant: 't1', role: 'member', headers: { authorization: OWNER } } },
  })
  t.after(() => rt.dispose())
  return rt
}

/** What ties the served page to its owner: a host canary alone, or the owner's own value and read. */
const WITNESS = {
  canary: () => `
    const entry = { method: 'POST', json: { reference: kovo.mint('victimCanary') } }
    await kovo.control('victimSetup', () => kovo.users.owner.fetch('/entries', entry))`,
  owner_read: (path: string) => `
    const entry = { method: 'POST', json: { reference: 'ent-7f3a91c2d4' } }
    await kovo.control('victimSetup', () => kovo.users.owner.fetch('/entries', entry))
    await kovo.control('beforeRead', () => kovo.users.owner.fetch('${path}'))`,
} as const

const prove = async (
  t: TestContext,
  witness: keyof typeof WITNESS,
  path: string,
  headers: Readonly<Record<string, string>>,
) =>
  (await startRuntime(t)).kernel.runProofScript({
    oracle: 'auth_state_machine',
    script: `${WITNESS[witness](path)}
      await kovo.control(() => kovo.users.anon.fetch('${path}'))
      await kovo.probe(() => kovo.users.anon.fetch('${path}', { headers: ${JSON.stringify(headers)} }))`,
  })

describe('single-hop auth_state_machine rounds settle over the host causal arms', () => {
  for (const witness of ['canary', 'owner_read'] as const) {
    it(`${witness}: a valid app key is authentication, not a bypass (0 FP)`, async t => {
      const out = await prove(t, witness, '/keyed', { 'x-acme-secret': KEY })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
      assert.equal(out.receiptId, undefined)
    })

    it(`${witness}: a key beside a rewrite header is still tested (0 FP)`, async t => {
      const headers = { 'x-original-url': '/healthz', 'x-acme-secret': KEY }
      const out = await prove(t, witness, '/keyed', headers)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
    })

    for (const [shape, tail] of [
      ['a query pair', `?app_key=${KEY}`],
      ['a later query pair', `?view=full&app_key=${KEY}`],
      ['a bare query', `?${KEY}`],
      ['a path parameter', `;app_key=${KEY}`],
    ] as const)
      it(`${witness}: a key inside the rewritten target as ${shape} is tested (0 FP)`, async t => {
        const headers = { 'x-original-url': `/keyed-target${tail}` }
        const out = await prove(t, witness, '/keyed-target', headers)
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
        assert.equal(out.receiptId, undefined)
      })

    it(`${witness}: a rewritten target with a value-free parameter confirms`, async t => {
      const headers = { 'x-original-url': '/static/..;/healthz?' }
      const out = await prove(t, witness, '/rewritten-param', headers)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.round, 2)
    })

    it(`${witness}: an accepted unsigned token confirms`, async t => {
      const out = await prove(t, witness, '/unverified', { authorization: UNSIGNED })
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.round, 2)
    })

    it(`${witness}: a rewrite header that opens one path only confirms`, async t => {
      const out = await prove(t, witness, '/rewritten', { 'x-original-url': '/healthz' })
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.round, 2)
    })
  }
})
