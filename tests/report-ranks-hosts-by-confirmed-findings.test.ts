/**
 * The report ranks each host by the confirmed findings the scan stored. Real: the engine seam, broker,
 * proof host, kernel, run session, its close, the store and the report. Stand-ins: the target app on 127.0.0.1, and the
 * engine, which runs the one proof script a model would have written.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const PROOF = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const rows = id => kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(id));
  await kovo.control('baseline', () => rows(bp.base));
  await rows(bp.trueArm);
  await rows(bp.falseArm);
`

/** Proves the one flaw through the run's own kernel port, then ends. */
const proves: KovoEngine = {
  id: 'one-proof',
  async run({ kernel }, { target }) {
    const proof = { oracle: 'query_differential', mode: 'sqli_boolean', script: PROOF }
    const { confirmed, reasonCode } = await kernel.runProofScript(proof)
    assert.ok(confirmed, reasonCode ?? 'not confirmed')
    return {
      ...{ engineId: 'one-proof', target, confirmedCount: 1, nonAuthzConfirmedCount: 1 },
      ...{ confirmedByOracle: { query_differential: 1 }, distinct2xxOps: 1, twoXxRate: 1 },
      ...{ turnsUsed: 1, spendUsd: 0, elapsedSec: 0 },
    }
  },
}

/** Scans two hosts, of which only the first has a flaw; returns how the exported report ranks each. */
async function ranksAfterScan(t: TestContext) {
  const app = await startHttpFixture(t, (req, _body, res) => {
    // The id is pasted into the query: `1 AND 1=1` finds the row and `1 AND 1=2` does not.
    const id = new URL(req.url ?? '/', 'http://app').searchParams.get('id') ?? ''
    const equality = /(\d+)\s*=\s*(\d+)/.exec(id)
    const rows = !equality || equality[1] === equality[2] ? [{ id: 1, label: 'alpha-record' }] : []
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ rows }))
  })
  const other = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const { seam, run, stored, session } = realScanSeam(t, { origins: [app.origin, other.origin] })
  assert.equal(await runCodingSwarmOnSeam(seam, run, proves), true)
  await session.dispose() // the report is written once the close has settled

  const { store } = stored
  assert.equal(store.run(run.id).status, 'complete')
  const confirmed = store.queryFindings(run.id).filter(f => f.status === 'confirmed')
  assert.deepEqual(
    confirmed.map(f => f.origin),
    [app.origin],
    'the scan stored its confirmed finding',
  )
  const report = store.runDetail(run.id).reports.at(-1)
  assert.ok(report)
  const { content } = exportReportMarkdown(store, run.id, report.id)
  const rankOf = (origin: string) =>
    content
      .split('\n')
      .find(line => line.startsWith(`| ${origin} |`))
      ?.split('|')[2]
      ?.trim()
  return { flawed: rankOf(app.origin), other: rankOf(other.origin) }
}

test('the report ranks a host critical when the scan confirmed a finding on it, and the other host low', async t => {
  const ranks = await ranksAfterScan(t)
  assert.notEqual(ranks.flawed, '**low**')
  assert.deepEqual(ranks, { flawed: '**critical**', other: '**low**' })
})
