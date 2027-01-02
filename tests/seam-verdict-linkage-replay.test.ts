/**
 * The emit side of the offline replay's settlement join: the live seam (`seamKernelSnapshotPort` + `reportSeamVerdict`)
 * over a real run store, read back by the canonical replay core. A confirmation no kernel judged is never emitted, and a
 * forged one fails the replay closed.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { runDirOf } from '../scripts/bench-trajectory-digest.mts'
import { replayKisCorpus } from '../scripts/lib/kis-replay-core.mts'
import {
  reportSeamVerdict,
  seamKernelSnapshotPort,
  verifyResultLinkageOf,
} from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { mintEvaluationId } from '../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import { runGrantIsolationCustodyOf } from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { anonymousItemRead } from './helpers/anonymous-read-round.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import { STORE_DB_FILE } from './helpers/store-template.ts'

const PRE_KERNEL = { kind: 'pre_kernel', stage: 'oracle_unroutable' } as const
const UNATTRIBUTED = { kind: 'unattributed', gap: 'no_recorded_exchange' } as const
const verdictOf = (confirmed: boolean, reasonCode: string | null) => ({
  ...{ confirmed, oracle: 'tenancy_canary', reasonCode, failedStage: 'kernel_prove' },
  findingId: confirmed ? 'finding' : null,
  reject: { witnessKind: null, factKind: null, errorClass: null, errorLine: null },
})

/** A run whose live seam settles one kernel verdict per attempt, then one rejection no kernel judged. */
async function settledRun(t: TestContext, cohort: string, attempts: readonly boolean[]) {
  const { seam, run, stored } = realScanSeam(t, { origins: ['https://app-a.example.test'] })
  const path = join(stored.store.directory, STORE_DB_FILE)
  const root = runDirOf(path)
  writeFileSync(join(root, 'scorecard.json'), JSON.stringify({ target: 'app-a', cohort }))
  const counters = new Map<string, number>()
  const bump = (name: string) => void counters.set(name, (counters.get(name) ?? 0) + 1)
  const kis = seamKernelSnapshotPort(seam, run.id, bump, 1024 * 1024)
  assert.ok(kis.port.kind === 'bound')
  const sink = { seam, kis: kis.linkage, bump }
  for (const [i, confirmed] of attempts.entries()) {
    const probe = `probe-${i}`
    const input = anonymousItemRead(probe, confirmed)
    const verdict = judgeRecordedTenancy(input)
    assert.equal(verdict.confirmed, confirmed, verdict.reason)
    const before = structuredClone(verdict)
    kis.port.onTenancyCanaryEvaluated(
      input,
      verdict,
      runGrantIsolationCustodyOf(undefined, ''),
      new Map(),
      mintEvaluationId(),
    )
    await kis.saved()
    assert.deepEqual(verdict, before, 'the tap never mutates the live verdict')
    assert.deepEqual(judgeRecordedTenancy(input), before, 'nor the input it was judged from')
    const settled = verdictOf(confirmed, verdict.rejectedBy ?? null)
    const judged = { kind: 'kernel', probeExchangeId: probe, proofExchanges: [] } as const
    reportSeamVerdict(sink, 'two_round', 'agent_prove', settled, judged, UNATTRIBUTED)
  }
  const unrouted = verdictOf(false, 'oracle_not_routable')
  reportSeamVerdict(sink, 'two_round', 'agent_prove', unrouted, PRE_KERNEL, UNATTRIBUTED)
  await kis.close()
  assert.equal(counters.get('kis.verify_result_linked_count'), attempts.length)
  assert.equal(counters.get('kis.verify_result_pre_kernel_reject_count'), 1)
  return { kind: 'sqlite', path, root } as const
}

test('every verdict the live seam settles joins the replay, which is complete until a linkage is lost or forged', async t => {
  const target = await settledRun(t, 'target', [true, false])
  const twin = await settledRun(t, 'clean_twin', [false])
  const replay = () => replayKisCorpus([target, twin], () => {})
  const whole = await replay()
  assert.equal(whole.kind, 'complete', whole.report.gaps.join())
  const { totals } = whole.report
  assert.deepEqual(
    [totals.linkedSettlements, totals.preKernelRejects, totals.unreplayableSettlements],
    [3, 2, 0],
  )
  assert.deepEqual([totals.cleanTwinSnapshotsEvaluated, totals.cleanTwinFPs], [1, 0])
  assert.deepEqual([totals.afterConfirmed, totals.flips, totals.regressions], [1, 0, 0])

  using db = new DatabaseSync(twin.path)
  const linkageRow = `SELECT MIN(id) FROM events WHERE kind = 'v9.option7.verify_result_linkage'`
  db.exec(`DELETE FROM events WHERE id = (${linkageRow})`)
  const torn = await replay()
  assert.deepEqual([torn.kind, torn.report.gaps], ['incomplete', ['unreplayable_settlements']])

  // Only the pre-kernel rejection is left. Either field claiming a confirmation trips the firewall, even alone.
  for (const forged of [`'$.outcome', 'confirmed'`, `'$.verified', json('true')`]) {
    db.exec(`UPDATE events SET detail = json_set(detail, ${forged}) WHERE id = (${linkageRow})`)
    const r = await replay()
    assert.deepEqual([r.kind, r.report.totals.firewallViolations], ['firewall_violation', 1])
  }
})

test('FP firewall: a pre_kernel_reject linkage can never carry a confirmed verdict', t => {
  const { seam, run, stored } = realScanSeam(t, { origins: ['https://app-a.example.test'] })
  const kis = seamKernelSnapshotPort(seam, run.id, () => {}, 1024)
  assert.throws(() => verifyResultLinkageOf(true, PRE_KERNEL, kis.linkage), {
    message:
      'soundness contract violated: engine.seam.pre_kernel_never_confirmed (stage=oracle_unroutable)',
  })
  const sink = { seam, kis: kis.linkage, bump: () => {} }
  const forged = verdictOf(true, null)
  assert.throws(
    () => reportSeamVerdict(sink, 'two_round', 'agent_prove', forged, PRE_KERNEL, UNATTRIBUTED),
    /engine\.seam\.pre_kernel_never_confirmed/,
  )
  const emitted = stored.events().filter(e => e.kind.startsWith('v9.option7.verify_result'))
  assert.deepEqual(emitted, [], 'a refused emit writes neither the verdict nor its linkage')
})
