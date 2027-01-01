/**
 * @kernel Place 6: does a broken escape hide a code that a visitor carried in the address?
 *
 * A visitor without a login is refused a report, then gets it with an extra `X-Forwarded-For: 127.0.0.1`. That proves a
 * faulty address check only when the request held no code that could open the report by itself. `safeDecode`
 * (`kernel/invariants/credential-provenance.ts`) leaves a whole path segment encoded when one escape in it is broken. A
 * voucher link "3fa9c07b1e 5%" goes out as `3fa9c07b1e%205%`, and the code in it is not seen.
 *
 *  - genuine: the app opens every report to the forged address;
 *  - harmless: the app ignores the address; the voucher code is switched on by its first visit and works from then on.
 *
 * A proof script cannot reach this rule today: the host refuses a chain of one step (`chain_edges_empty`) before the
 * kernel judges it. So a REAL proof host sends and records the round over a 127.0.0.1 app, and the kernel's own judge
 * reads that record.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import { isCredentiallessEntry } from '../src/server/kernel/invariants/credential-provenance.ts'
import { buildEntry } from './kernel-prop/generators.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { realProveHost } from './helpers/real-seam-send.ts'

const LOCAL = '127.0.0.1'
const REPORT = { records: [{ id: 'rec-1', email: 'ops@acme.test', apiQuota: 9000 }] }

type Round = 'genuine' | 'harmless'

async function judge(t: TestContext, round: Round, name: string) {
  const visited = new Set<string>()
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const target = req.url ?? '/'
      const isOpen =
        round === 'genuine' ? req.headers['x-forwarded-for'] === LOCAL : visited.has(target)
      visited.add(target)
      res.writeHead(isOpen ? 200 : 403, { 'content-type': 'application/json' })
      res.end(JSON.stringify(isOpen ? REPORT : { error: 'forbidden' }))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  const run = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 1000 },
    personas: [
      {
        ...{ handle: 'ann', secret: 'ann_5f0c2a9e41d78b1e7d3c', roleLabel: 'member' },
        ...{ tenantRef: 't1', authKind: 'bearer' as const },
      },
    ],
  })
  const egress = realEgressContext(run)
  t.after(() => run.broker.closeTransport())
  await realProveHost(run, {}, egress).host.runProofScript({
    oracle: 'auth_bypass',
    script: `
const report = '/api/reports/${name}'
await kovo.control('anonControl', () => kovo.users.anon.fetch(report))
await kovo.probe(() => kovo.users.anon.fetch(report, { headers: { 'x-forwarded-for': '${LOCAL}' } }))`,
  })
  const [control, probe] = egress.factLog.orderedExchanges()
  assert.ok(control && probe)
  const sent = `${control.status} then ${probe.status} on ${probe.pathAndQuery}`
  const claim = 'A forged client address opened the report.'
  const hop = {
    ...{ hopId: 'step_1', surface: 'http' as const, claimedDelta: claim },
    target: { origin, method: 'GET', pathAndQuery: probe.pathAndQuery },
    ...{ exchangeIds: [probe.exchangeId], oobEventIds: [], browserTraceIds: [] },
    ...{ producedCapabilities: [], consumedCapabilities: [] },
  }
  const v = evaluateTerminalOracle(
    egress.factLog.scopedProjection(
      {
        ...{ controlArms: new Set([control.exchangeId]), tainted: new Set<string>() },
        ...{ correlations: new Map(), entities: new Map(), sessionCustody: new Map() },
      },
      { runId: run.run.id },
    ),
    {
      kind: 'composite',
      receipt: {
        ...{ chainId: 'forged-address', terminalVulnClass: 'auth_bypass' },
        ...{ hops: [hop], causalEdges: [], replayMode: 'fresh_clean_replay' },
        terminalImpact: {
          ...{ terminalHopId: 'step_1', terminalExchangeId: probe.exchangeId },
          ...{ claimedImpact: claim, summary: claim },
          ...{ preChainControlExchangeIds: [control.exchangeId], postChainReadbackExchangeIds: [] },
        },
      },
    },
    { runId: run.run.id, attackerPersonas: ['ann'] },
  )
  return { confirmed: v.confirmed, reason: v.reason, sent, brief: `${sent}: ${v.reason}` }
}

describe('place 6: a code carried in the address by a visitor without a login (@kernel)', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('genuine: a forged address that opens the report confirms', async t => {
    const r = await judge(t, 'genuine', 'plan 5%')
    assert.equal(r.sent, '403 then 200 on /api/reports/plan%205%')
    assert.equal(r.confirmed, true, r.brief)
  })

  it('harmless: a report opened by the voucher code never confirms', async t => {
    const r = await judge(t, 'harmless', '3fa9c07b1e 5%')
    assert.equal(r.sent, '403 then 200 on /api/reports/3fa9c07b1e%205%')
    assert.equal(r.confirmed, false, r.brief)
  })

  it('harmless without the broken escape: refused, the address holds a code', async t => {
    const r = await judge(t, 'harmless', '3fa9c07b1e 5')
    assert.equal(r.sent, '403 then 200 on /api/reports/3fa9c07b1e%205')
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.reason, /must start from an allowed attackerPersona/)
  })
})

describe('a vault placeholder in a request (@kernel)', () => {
  const isCredentialless = (path: string) =>
    isCredentiallessEntry(
      buildEntry({ id: 'x', method: 'GET', status: 200, path, persona: null, ts: 1 }),
    )

  it('a request that carried a vault value is never read as credential-free', () => {
    assert.equal(isCredentialless('/100?k=%5Bredacted%3Avault%5D'), false)
    assert.equal(isCredentialless('/100%?a=1&k=%5Bredacted%3Avault%5D'), false)
  })

  it('a guess past a broken escape is no credential: an anonymous read stays a public-route witness', () => {
    assert.equal(isCredentialless('/notes/1?%u0074oken=1'), true)
    assert.equal(isCredentialless('/notes/1?k=%5Bredacted%3Avault%5D%zz'), true)
  })

  it('a broken escape alone is no credential', () => {
    assert.equal(isCredentialless('/100%?k=%5Bopen%3Anow%5D'), true)
  })
})
