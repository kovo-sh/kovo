/**
 * Which kernel capsule a verdict links to when the kernel did not file the round under its decisive probe (<5s, $0):
 *   - a live rejected `query_differential` proof (real prove host -> broker -> 127.0.0.1 app -> kernel -> run store)
 *     leaves no verdict uncaptured;
 *   - a verdict that only kernels without a capsule codec judged says so, and never borrows a sibling arm's capsule;
 *   - a rejected round that only drove the browser names its sealed document load as its decisive probe.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import { seamKernelSnapshotPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { anonymousItemRead } from './helpers/anonymous-read-round.ts'
import { browserBinding } from './helpers/brokered-visit-driver.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
} from './helpers/universal-prove-loopback.ts'

describe('a live rejected query_differential verdict links to the capsule of its six-arm window', () => {
  let host: SeamScanSharedHost
  before(async () => void (host = await createSeamScanSharedHost()))
  after(() => host?.dispose())

  /** One proof against a route that binds its filter as one value. */
  async function prove(t: TestContext) {
    const { origin } = await listenDisposable(t, (req, res) => {
      const isHit = new URL(req.url ?? '/', 'http://loopback').searchParams.get('id') === '1'
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: isHit ? [{ id: 1, label: 'alpha-record' }] : [] }))
    })
    const headers = { authorization: 'Bearer DUMMY_CRED_READER_001' }
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      { target: origin, personas: { reader: { tenant: 't1', role: 'member', headers } } },
    )
    try {
      const out = await rt.kernel.runProofScript({
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: `
          const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
          const get = id => kovo.user('reader').fetch('/safe', { query: { id } })
          await kovo.control('baseline', () => get(bp.base))
          await get(bp.trueArm)
          await get(bp.falseArm)`,
      })
      const runId = rt.cell.run.id
      const rows = host.storage.listKernelInputSnapshots(runId)
      const links = host.storage
        .eventsAfter(runId, 0)
        .filter(e => e.kind === 'v9.option7.verify_result_linkage')
        .map(e => (e.detail as { linkage: { kind: string; kisId?: string } }).linkage)
      const linked = links.map(l => rows.find(r => r.id === l.kisId))
      return { out, links, linked, uncaptured: rt.counters()['kis.verify_result_uncaptured_count'] }
    } finally {
      await rt.dispose()
    }
  }

  it('every arm is accounted for: nothing is uncaptured', async t => {
    const { out, links, linked, uncaptured } = await prove(t)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(uncaptured ?? 0, 0, JSON.stringify(links))
    assert.deepEqual(
      linked.map(r => [r?.oracle, r?.outcome]),
      [['query_differential', 'rejected']],
    )
  })
})

describe('the run port reads the exchanges of the proof where no kernel judged its probe', () => {
  function openPort(t: TestContext) {
    const { seam, run } = realScanSeam(t, { origins: ['https://app-a.example.test'] })
    const kis = seamKernelSnapshotPort(seam, run.id, () => {}, 1024 * 1024)
    t.after(kis.close)
    const { port } = kis
    assert.ok(port.kind === 'bound')
    const judge = async (arm: string, confirmed: boolean): Promise<void> => {
      const input = anonymousItemRead(arm, confirmed)
      const verdict = judgeRecordedTenancy(input)
      assert.equal(verdict.confirmed, confirmed, verdict.reason)
      const custody = runGrantIsolationCustodyOf(undefined, '')
      port.onTenancyCanaryEvaluated(input, verdict, custody, new Map(), mintEvaluationId())
      await kis.saved()
    }
    const direct = (...arms: string[]) => port.onDirectKernelEvaluated(arms, mintEvaluationId())
    return { link: kis.linkage.linkOf, judge, direct }
  }
  const WITHOUT_CODEC = { kind: 'uncaptured', reason: 'kernel_without_codec' }
  const MISSING = { kind: 'uncaptured', reason: 'no_snapshot_for_probe' }

  it('a capsule filed under another arm answers for the verdict, and only within its own proof', async t => {
    const { link, judge } = openPort(t)
    await judge('denied', false)
    assert.equal(link('probe', false, ['denied', 'probe']).kind, 'linked')
    assert.deepEqual(link('probe', false, ['probe']), MISSING)
  })

  it('a confirmation rests on the confirmed capsule of another arm, never on a rejected one', async t => {
    const { link, judge } = openPort(t)
    await judge('false_2', true)
    assert.equal(link('probe', true, ['false_2', 'probe']).kind, 'linked')
    await judge('arm', false)
    assert.deepEqual(link('probe', true, ['arm', 'probe']), {
      kind: 'uncaptured',
      reason: 'snapshot_verdict_mismatch',
    })
  })

  it('a verdict of a kernel without a codec says so, on its probe or on another arm', async t => {
    const { link, judge, direct } = openPort(t)
    direct('probe')
    assert.deepEqual(link('probe', true, ['probe']), WITHOUT_CODEC)
    assert.deepEqual(link('other', true, ['probe', 'other']), WITHOUT_CODEC)
    assert.deepEqual(link('other', true, ['other']), MISSING)
    // A confirmed sibling claim keeps its own capsule: it never backs the claim another kernel judged on `probe`.
    await judge('sibling', true)
    assert.deepEqual(link('probe', true, ['sibling', 'probe']), WITHOUT_CODEC)
  })
})

it('a rejected round that only drove the browser names its document load as the decisive probe', async t => {
  const viewer = [
    { handle: 'viewer', tenant: 't-a', role: 'member', token: 'DUMMY_CRED_VIEWER_001' },
  ]
  const origin = await startJsonFixture(t, viewer, () => [200, { page: 'plain' }])
  const { host, factLog } = loopbackProveHost(t, origin, viewer, {
    kernelSnapshots: loopbackKisCapture(t, origin, viewer).port,
    browserPort: browserBinding(origin),
  })
  const { outcome, hostGap, probeExchangeId } = await host.runProofScriptDecisive({
    oracle: 'xss_reflected',
    script: `
      const n = kovo.mint('browserExecNonce')
      const open = async q => {
        const page = await kovo.user('viewer').newPage()
        await page.goto('/search?q=' + q)
      }
      await kovo.control(() => open('plain'))
      await kovo.probe(() => open(n))`,
  })
  assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
  assert.ok(hostGap !== null && probeExchangeId !== null, JSON.stringify(outcome))
  assert.equal(probeExchangeId, hostGap.claims.probe)
  assert.match(factLog.getExchange(probeExchangeId)?.pathAndQuery ?? '', /^\/search\?q=(?!plain)/)
})
