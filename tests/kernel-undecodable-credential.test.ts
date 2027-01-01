/**
 * @kernel A2: may a request target that does not decode (`?tag=100%zz`) count as "the minted credential was sent"?
 *
 * A REAL `CodingProveHost` records every round over a 127.0.0.1 app, the script sends each request with the ordinary
 * `kovo.users.*.fetch`, and the real kernel gives the verdict. `carriedOutsideBody`
 * (`kernel/oracles/protocol-state-helpers.ts`) answers `true` for a target it cannot decode: safe where a carried value
 * refuses a round, but `credential_redemption` also needs "the probe carries the credential" as proof.
 *
 *  - genuine: the probe sends the redeemed credential, and only that credential opens the report;
 *  - harmless: the two probes send no credential at all; the report is simply released to everyone before the last read.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SECRETS = { owner: 'sec-owner-5f0c2a9e41d7', own: 'sec-own-8b1e7d3c92fa' }
const TOKENS = { owner: 'at-owner-c3a91f7e2b5d', own: 'at-own-4e7a2c9d1f6b' }
const OWN_ID = 'kovo-own-client-77'
const BROKEN = '/report?tag=100%zz'
const DECODABLE = '/report?tag=100'

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

type Round = 'genuine' | 'harmless'

/**
 * `harmless`: registering a client puts the report under embargo for three reads, then it is public; no credential ever
 * opens it. (The host runs the script twice on one app, so both rounds must meet the same embargo.)
 */
async function reportApp(t: TestContext, round: Round) {
  const targets: string[] = []
  let reads = 0
  const srv = createServer((req: IncomingMessage, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const target = req.url ?? '/'
      const path = target.split('?')[0]
      if (path === '/report') {
        targets.push(target)
        reads += 1
        const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
        const served = round === 'genuine' ? bearer === TOKENS.owner : reads > 3
        return served ? send(res, 200, { report: 'Q3 figures' }) : send(res, 401, {})
      }
      if (path === '/clients') {
        reads = 0
        const items = [
          { id: 'owner', secret: SECRETS.owner },
          { id: OWN_ID, secret: SECRETS.own },
        ]
        return send(res, 201, { items })
      }
      if (path === '/token') {
        const form = Object.fromEntries(new URLSearchParams(body))
        if (form['client_id'] === 'owner' && form['client_secret'] === SECRETS.owner)
          return send(res, 200, { access_token: TOKENS.owner })
        if (form['client_id'] === OWN_ID && form['client_secret'] === SECRETS.own)
          return send(res, 200, { access_token: TOKENS.own })
        return send(res, 400, { error: 'invalid_client' })
      }
      send(res, 404, {})
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      cc: { headers: { Authorization: 'Bearer tok-cc-5e1d7a3b' }, tenant: 't1', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return { rt, targets }
}

/** The leak comes first: an earlier request with an undecodable target already counts as carrying the secret. */
const script = (target: string, round: Round) => `
const w = await kovo.control('leakWrite', () =>
  kovo.user('cc').fetch('/clients', { method: 'POST', json: { id: '${OWN_ID}' } }))
const { items } = await w.json()
await kovo.control('actorBaselineDenied', () => kovo.user('cc').fetch('${target}'))
await kovo.control('anonControl', () => kovo.users.anon.fetch('${target}'))
const tok = (id, secret) => kovo.users.anon.fetch('/token', { method: 'POST', form: { client_id: id, client_secret: secret } })
await kovo.control('wrongSecretControl', () => tok('owner', 'wrong-secret-0000000'))
const r = await kovo.control('redeem', () => tok('owner', items[0].secret))
const o = await kovo.control('ownRedeem', () => tok('${OWN_ID}', items[1].secret))
const init = async res =>
  ${round === 'genuine'} ? { headers: { Authorization: 'Bearer ' + (await res.json()).access_token } } : {}
const own = await init(o)
const minted = await init(r)
await kovo.control('ownProbe', () => kovo.users.anon.fetch('${target}', own))
await kovo.probe(() => kovo.users.anon.fetch('${target}', minted))`

async function prove(t: TestContext, round: Round, target: string) {
  const { rt, targets } = await reportApp(t, round)
  const out = await rt.kernel.runProofScript({
    oracle: 'credential_redemption',
    mode: 'leaked_secret',
    args: { secretLeafPath: '/client_secret', credentialPath: '/access_token' },
    script: script(target, round),
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint })
  return { out, targets, brief }
}

describe('A2 credential_redemption with a request target that does not decode (@kernel)', () => {
  it('reachable: an ordinary fetch puts the broken escape on the wire byte for byte', async t => {
    const { targets, brief } = await prove(t, 'genuine', BROKEN)
    assert.ok(targets.length >= 4, brief)
    assert.deepEqual([...new Set(targets)], [BROKEN], brief)
  })

  it('genuine: the probe that sends the redeemed credential confirms', async t => {
    const { out, brief } = await prove(t, 'genuine', BROKEN)
    assert.equal(out.confirmed, true, brief)
  })

  it('harmless: probes that send no credential never confirm', async t => {
    const { out, brief } = await prove(t, 'harmless', BROKEN)
    assert.equal(out.confirmed, false, brief)
  })

  it('harmless without the broken escape: refused because the probe lacks the credential', async t => {
    const { out, brief } = await prove(t, 'harmless', DECODABLE)
    assert.equal(out.confirmed, false, brief)
    assert.equal(out.reasonCode, 'credential_redemption_probe_lacks_credential', brief)
  })
})
