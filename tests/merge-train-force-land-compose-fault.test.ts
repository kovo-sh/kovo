/**
 * pmr-94d3361cfbf3: a force-land whose compose step faulted (merge-batch `buildTip` returned `faults`, a compose git
 * that named no verdict) refuses retriably as `tip_infra` with exit 75 (`outcomeExitCode` of an `infra_fault`). It is
 * read before any conflict verdict (never `reason=conflict` / exit 1, even when the faulted compose also reports a
 * conflict), never moves main or origin, never ledgers a row, never announces, and leaves the ticket `failed`.
 * Hermetic: temp repo + bare origin (forceLandFixture), in-process CLI with an injected faulting `loadBuildTip`.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { outcomeExitCode } from '../scripts/lib/merge-infra-verdict.mts'
import { forceLandCli, readForceLandRows } from '../scripts/lib/merge-train-force-land.mts'
import { forceLandFixture } from './helpers/force-land-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const { readQueue } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)
const { trainPush } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-git-facts.mts')).href
)

const BRANCH = 'agents/tool'

test('a faulted compose refuses tip_infra with exit 75, before conflicts, and ledgers nothing', async t => {
  const s = forceLandFixture(t)
  const sha = s.head(BRANCH, { 'scripts/tool.mts': 'export const a = 2\n' })
  const ticket = {
    branch: BRANCH,
    sha,
    state: 'failed',
    status: 'GATE_FAILED',
    logPath: s.redLog,
    failure: { logPath: s.redLog, failedTests: ['tests/sometimes-red.test.ts'] },
  }
  const q = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }
  writeFileSync(s.queueFile, `${JSON.stringify(q, null, 2)}\n`)
  const mainBefore = s.git(s.repo, 'rev-parse', 'main')
  const originBefore = s.git(s.origin, 'rev-parse', 'main')
  const saved = { gate: process.env.KOVO_GATE_STATE_DIR, state: process.env.KOVO_STATE_DIR }
  process.env.KOVO_GATE_STATE_DIR = s.stateDir
  process.env.KOVO_STATE_DIR = s.queueDir
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => (
    lines.push(String(chunk)),
    true
  )) as never
  let composed = 0
  let settles = 0
  let code: number
  try {
    code = await forceLandCli(
      { branch: BRANCH, by: 'oncall', reason: 'r', repo: s.repo },
      {
        queueFile: s.queueFile,
        queueDir: s.queueDir,
        readQueue,
        markLanded: () => (settles++, true),
        push: trainPush,
        postMergeReview: () => assert.fail('a refused landing starts no review'),
        loadBuildTip: async () => (_repo, _base, branches) => {
          composed++
          assert.deepEqual(branches, [{ name: BRANCH, sha }])
          return {
            tip: '',
            generatedReset: { kind: 'none' },
            // A faulted compose may also surface a conflict-looking member: the fault wins.
            conflicts: [{ name: BRANCH, reason: 'merge-tree exited 128' }],
            faults: [
              {
                name: BRANCH,
                fault: 'no_verdict',
                detail: 'merge-tree exited 128 with no verdict',
              },
            ],
          }
        },
      },
    )
  } finally {
    process.stderr.write = write
    process.env.KOVO_GATE_STATE_DIR = saved.gate
    process.env.KOVO_STATE_DIR = saved.state
    if (saved.gate === undefined) delete process.env.KOVO_GATE_STATE_DIR
    if (saved.state === undefined) delete process.env.KOVO_STATE_DIR
  }
  const err = lines.join('')
  const infra = outcomeExitCode({ kind: 'infra_fault', fault: 'no_verdict', detail: 'x' })
  assert.equal(infra, 75, 'an infra_fault outcome is the retriable exit')
  assert.equal(code, infra, err)
  assert.equal(composed, 1)
  assert.match(
    err,
    /FORCE_LAND_REFUSED branch=agents\/tool reason=tip_infra: agents\/tool: no_verdict: merge-tree exited 128 with no verdict/,
  )
  assert.doesNotMatch(err, /reason=conflict/)
  assert.doesNotMatch(err, /FORCE_LANDED/)
  assert.equal(settles, 0, 'never settled')
  assert.equal(s.git(s.repo, 'rev-parse', 'main'), mainBefore, 'main unmoved')
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), originBefore, 'origin unmoved')
  assert.equal(readForceLandRows(s.stateDir).rows.length, 0, 'nothing ledgered')
  assert.ok(!existsSync(join(s.queueDir, 'main-landings.jsonl')), 'nothing announced')
  assert.equal(readQueue(s.queueFile).entries[0].state, 'failed', 'ticket stays failed')
})
