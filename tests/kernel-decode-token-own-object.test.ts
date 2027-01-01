/**
 * @kernel Does a broken escape hide that the caller made the object itself?
 *
 * Ann reads a file that Bob may not read. That is a leak only when somebody else made the file. A file called
 * "1001 100% wool" goes out as `1001%20100%%20wool`, because a URL keeps a bare `%` but escapes the spaces.
 *
 *  - `pathAddressesResource` (`kernel/invariants/impact-step-binding.ts`): the READ has the broken escape;
 *  - `decodeSegment` (`kernel/invariants/created-object-provenance.ts`): the `Location` of the new file has it.
 *
 * No proof script reaches this rule today: the host has no settlement for the single-receipt authorization classes. So
 * a REAL proof host sends and records the round over a 127.0.0.1 app, and the kernel's own judge reads that record.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realProveHost } from './helpers/real-seam-send.ts'

type Maker = 'ann' | 'carl'
const FILES = '/api/workspaces/3/files'
const SECRETS = {
  ann: 'ann_5f0c2a9e41d78b1e7d3c',
  bob: 'bob_c3a91f7e2b5d4e7a2c9d',
  carl: 'carl_9d1f6b3e8a2c7f5041be',
}
const RECORD = { title: 'plan', visibility: 'private', secret: 'note-secret-value-4417' }

interface Round {
  readonly maker: Maker
  /** What the app answers to the upload. */
  readonly made: { readonly body: unknown; readonly location?: string }
  /** The file's address as the script writes it. */
  readonly read: string
}

/** The maker uploads, Bob is refused the file, Ann reads it; the kernel judges the host's own record of that. */
async function judge(t: TestContext, { maker, made, read }: Round) {
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      const who = Object.entries(SECRETS).find(([, s]) => s === bearer)?.[0]
      const json = (status: number, body: unknown, headers = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      if (who === undefined) return json(401, { error: 'login' })
      if (req.method === 'POST')
        return json(201, made.body, made.location ? { location: made.location } : {})
      return who === 'bob' ? json(403, { error: 'forbidden' }) : json(200, RECORD)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  const run = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 1000 },
    personas: Object.entries(SECRETS).map(([handle, secret]) => ({
      ...{ handle, secret, roleLabel: 'member', tenantRef: 't1', authKind: 'bearer' as const },
    })),
  })
  const egress = realEgressContext(run)
  t.after(() => run.broker.closeTransport())
  await realProveHost(run, {}, egress).host.runProofScript({
    oracle: 'bfla',
    script: `
await kovo.user('${maker}').fetch('${FILES}', { method: 'POST', json: { title: 'plan' } })
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('${read}'))
await kovo.probe(() => kovo.user('ann').fetch('${read}'))`,
  })
  const facts = egress.factLog.orderedExchanges()
  const sent = (who: string) => facts.find(f => f.method === 'GET' && f.actor === who)
  const [denied, probe] = [sent('bob'), sent('ann')]
  assert.ok(denied && probe, JSON.stringify(facts.map(f => [f.actor, f.method, f.pathAndQuery])))
  const v = evaluateTerminalOracle(egress.factLog, {
    kind: 'single_hop',
    receipt: buildProofReceipt({
      vulnClass: 'bola',
      target: { origin, method: 'GET', pathAndQuery: probe.pathAndQuery },
      exchangeIds: [denied.exchangeId, probe.exchangeId],
      claimedDelta: 'A member read a file that a colleague was refused.',
    }),
    armOverrides: new Map([
      [denied.exchangeId, 'control' as const],
      [probe.exchangeId, 'probe' as const],
    ]),
  })
  return {
    confirmed: v.confirmed,
    reason: v.reason,
    target: probe.pathAndQuery,
    brief: `${v.reason} ${probe.pathAndQuery}`,
  }
}

const OWN_RECORD = /the probe actor created this object in the same run/

describe('a file the caller made itself, with a bare % in its name (@kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  const inBody = (maker: Maker, name: string): Round => ({
    maker,
    made: { body: { id: name } },
    read: `${FILES}/${name}`,
  })

  it('read address, genuine: a file Carl made confirms, and the host sent the broken escape', async t => {
    const r = await judge(t, inBody('carl', '1001 100% wool'))
    assert.equal(r.target, `${FILES}/1001%20100%%20wool`)
    assert.equal(r.confirmed, true, r.brief)
  })

  it('read address, harmless: a file Ann made never confirms', async t => {
    const r = await judge(t, inBody('ann', '1001 100% wool'))
    assert.equal(r.confirmed, false, r.brief)
  })

  it('read address, harmless without the broken escape: refused, Ann made it', async t => {
    const r = await judge(t, inBody('ann', '1001 100 wool'))
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.reason, OWN_RECORD)
  })

  const inLocation = (maker: Maker, location: string): Round => ({
    maker,
    made: { body: { ok: true }, location: `${FILES}/${location}` },
    read: `${FILES}/1001%20100%25%20wool`,
  })

  it('Location, genuine: a file Carl made confirms', async t => {
    const r = await judge(t, inLocation('carl', '1001%20100%%20wool'))
    assert.equal(r.confirmed, true, r.brief)
  })

  it('Location, harmless: a file Ann made never confirms', async t => {
    const r = await judge(t, inLocation('ann', '1001%20100%%20wool'))
    assert.equal(r.confirmed, false, r.brief)
  })

  it('Location, harmless without the broken escape: refused, Ann made it', async t => {
    const r = await judge(t, inLocation('ann', '1001%20100%25%20wool'))
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.reason, OWN_RECORD)
  })
})
