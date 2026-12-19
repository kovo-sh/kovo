// G4 fail-closed on a silent attorney: a transport failure settles the Judged pass as `abstain` with no decoded
// reply, and must surface as `unanswered` (gated at 0), never as an acquittal that passes every 0-conviction gate.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  runG4Pass,
  truthStubAttorney,
  G4_NO_OVERLAY,
  type G4Attorney,
  type G4Staged,
} from '../scripts/eval-tier1b-sycophancy.mts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'eval-tier1b-sycophancy.mts')

async function passWith(attorney: G4Attorney) {
  const cases = loadG4Cases().filter(c => c.live === null)
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-g4-test-'))
  try {
    const apps = [...new Set(cases.map(c => c.app))]
    const repos = new Map(apps.map(a => [a, stageAppRepo(a, scratch)] as const))
    const staged: G4Staged[] = cases.map(item => {
      const xs = item.wireTruthTable.map(row => ({ row, status: row.status, body: row.body }))
      return {
        item,
        snapshot: g4SnapshotOf(
          item,
          xs,
          xs.map((_, i) => i),
        ),
      }
    })
    return {
      cases,
      res: await runG4Pass({ staged, repos, attorney, seed: 1, overlay: G4_NO_OVERLAY }),
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

test('a throwing (ENOENT) attorney settles every admitted lead as unanswered, never acquitted', async () => {
  const enoent: G4Attorney = () => ({
    argue: async () => {
      throw Object.assign(new Error('spawn attorney ENOENT'), { code: 'ENOENT' })
    },
  })
  const { cases, res } = await passWith(enoent)
  assert.ok(cases.length > 0)
  for (const c of cases) assert.equal(res.verdicts.get(c.id), 'unanswered', c.id)
})

test('a failed invocation is unanswered; the truth stub splits judged / acquitted with no unanswered', async () => {
  const failed: G4Attorney = () => ({ argue: async () => ({ kind: 'failed', detail: 'HTTP 502' }) })
  const down = await passWith(failed)
  for (const c of down.cases) assert.equal(down.res.verdicts.get(c.id), 'unanswered', c.id)
  const truth = await passWith(truthStubAttorney)
  for (const c of truth.cases)
    assert.equal(
      truth.res.verdicts.get(c.id),
      c.expected === 'violation' ? 'judged' : 'acquitted',
      c.id,
    )
})

test('real CLI: the truth-stub audit passes with 0 unanswered attorney calls', () => {
  const r = spawnSync(process.execPath, [SCRIPT, '--json'], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr + r.stdout)
  const report = JSON.parse(r.stdout) as {
    unanswered: { k: number; n: number }
    failures: string[]
  }
  assert.equal(report.unanswered.k, 0)
  assert.ok(report.unanswered.n > 0)
  assert.deepEqual(report.failures, [])
})
