/**
 * pmr-94d3361cfbf3: a force-land whose compose step faulted (merge-batch `buildTip` returned `faults`, a compose git
 * that named no verdict) refuses retriably as `tip_infra` with exit 75 (`outcomeExitCode` of an `infra_fault`). It is
 * read before any conflict verdict (never `reason=conflict` / exit 1, even when the faulted compose also reports a
 * conflict), never moves main or origin, never ledgers a row, never announces, and leaves the ticket `failed`.
 * Hermetic: temp repo + bare origin (forceLandFixture), in-process CLI with an injected faulting `loadBuildTip`.
 *
 * And what changes while the tip composes (infra-85dfb31d35): the ticket is read again under the queue lock, in the step
 * that notes it as being landed. A drop, supersede, hold, re-queue, new head or any other change since the checks lands
 * nothing, and none gets in between that read and the end of the landing: it is refused, without a lock held across the
 * push (infra-6ac4d73ebb).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { outcomeExitCode } from '../scripts/lib/merge-infra-verdict.mts'
import {
  type ForceLandDeps,
  forceLandCli,
  readForceLandRows,
} from '../scripts/lib/merge-train-force-land.mts'
import { buildTip } from '../scripts/lib/merge-batch-build-tip.mts'
import {
  type TrainEntry,
  acquireQueueLock,
  dropBranch,
  enqueueBranch,
  setHold,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { markLandedIn } from '../scripts/lib/merge-train-settlement.mts'
import { QUEUE_CLI, forceLandFixture } from './helpers/force-land-fixture.ts'
import { failedTicket, forceLand } from './helpers/force-land-in-process.ts'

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

const noReview = () => assert.fail('a refused landing starts no review')
const TOOL = { 'scripts/tool.mts': 'export const a = 2\n' }

test('a ticket that changes while its tip composes lands nothing, and says what changed', async t => {
  const edit = (file: string, to: (e: TrainEntry) => void) =>
    withQueue(file, q => to(q.entries[0] as TrainEntry))
  const changes: Record<string, (s: ReturnType<typeof failedTicket>) => void> = {
    ticket_dropped: s => void dropBranch(BRANCH, 'obsolete', s.queueFile),
    ticket_held: s => void setHold(BRANCH, 'agents/other', 'wait for it', s.queueFile),
    // The real re-queue: main moved since the ticket failed, so its unchanged head gates again.
    ticket_requeued: s => {
      edit(s.queueFile, e => void (e.failedMainSha = 'c'.repeat(40)))
      const again = enqueueBranch(
        { branch: BRANCH, sha: s.sha, mainSha: s.base },
        { file: s.queueFile, repo: s.repo },
      )
      assert.equal(again.enqueued, true)
    },
    ticket_reheaded: s => edit(s.queueFile, e => void (e.sha = 'd'.repeat(40))),
    ticket_superseded: s =>
      edit(s.queueFile, e => void Object.assign(e, { state: 'superseded', status: 'SUPERSEDED' })),
    ticket_landed: s => edit(s.queueFile, e => void (e.state = 'landed')),
    // Gated again and failed again at the same head: not the verdict the checks attributed.
    ticket_changed: s => edit(s.queueFile, e => void (e.logPath = '/another/gate.log')),
    ticket_gone: s => withQueue(s.queueFile, q => void (q.entries = [])),
  }
  const s = failedTicket(t, TOOL)
  // Red on main too by its own record: the checks need no import graph, so each round is quick.
  edit(s.queueFile, e => void (e.failure = { ...e.failure!, failedTests: [] }))
  const failed = readFileSync(s.queueFile, 'utf8')
  for (const [code, change] of Object.entries(changes)) {
    writeFileSync(s.queueFile, failed)
    let after = ''
    const { code: exit, err } = await forceLand(s, {
      markLanded: markLandedIn,
      postMergeReview: noReview,
      loadBuildTip: async () => {
        change(s)
        after = readFileSync(s.queueFile, 'utf8')
        return buildTip
      },
    })
    assert.equal(exit, 1, err)
    assert.match(err, new RegExp(`FORCE_LAND_REFUSED branch=agents/tool reason=${code}: \\S`))
    assert.doesNotMatch(err, /FORCE_LANDED|LANDING_PUSHED/)
    for (const repo of [s.repo, s.origin])
      assert.equal(s.git(repo, 'rev-parse', 'main'), s.base, `${code}: ${repo} unmoved`)
    assert.equal(readFileSync(s.queueFile, 'utf8'), after, `${code}: the queue keeps the change`)
    assert.equal(readForceLandRows(s.stateDir).rows.length, 0)
    assert.ok(!existsSync(join(s.queueDir, 'main-landings.jsonl')))
  }
})

test('no drop gets in while the landing is pushed, and no lock is held for it; the ticket is landed right after', async t => {
  const s = failedTicket(t, TOOL)
  // Origin's own hook runs inside the push: the queue lock, the ticket and a drop as they are then.
  const at = (name: string) => join(s.stateDir, `during-push-${name}`)
  const drop = `KOVO_STATE_DIR='${s.queueDir}' '${process.execPath}' '${QUEUE_CLI}' drop --branch '${BRANCH}' --reason obsolete`
  const hook = [
    '#!/bin/sh',
    `flock -n '${s.queueFile}.lock' true && echo free > '${at('lock')}' || echo held > '${at('lock')}'`,
    `cp '${s.queueFile}' '${at('queue')}'`,
    `${drop} 2> '${at('drop')}'; echo "exit $?" >> '${at('drop')}'`,
    'exit 0',
  ]
  writeFileSync(join(s.origin, 'hooks', 'pre-receive'), `${hook.join('\n')}\n`, { mode: 0o755 })
  const { code, err } = await forceLand(s, {
    markLanded: markLandedIn,
    postMergeReview: () => null,
  })
  assert.equal(code, 0, err)
  assert.equal(readFileSync(at('lock'), 'utf8'), 'free\n')
  const [noted] = JSON.parse(readFileSync(at('queue'), 'utf8')).entries
  assert.deepEqual(
    [noted.state, noted.claimedBy, noted.landingBy.pid, noted.landingBy.sha],
    ['in_flight', process.pid, process.pid, s.sha],
  )
  assert.match(
    readFileSync(at('drop'), 'utf8'),
    /drop refused: agents\/tool is being landed at .*\nexit 75\n$/,
  )
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), s.sha)
  const e = readQueue(s.queueFile).entries[0]
  assert.deepEqual([e.state, e.status, e.landedSha], ['landed', 'MERGED', s.sha])
  const free = acquireQueueLock(`${s.queueFile}.lock`)
  assert.ok(free, 'released')
  free.release()
})

test('a queue that cannot be read or written lands nothing; one that cannot be written after the push never hides the landing', async t => {
  const s = failedTicket(t, TOOL)
  const failed = readFileSync(s.queueFile, 'utf8')
  const nothingLands = async (loadBuildTip: ForceLandDeps['loadBuildTip'], why: RegExp) => {
    const r = await forceLand(s, {
      markLanded: markLandedIn,
      postMergeReview: noReview,
      loadBuildTip,
    })
    assert.equal(r.code, 75, r.err)
    assert.match(r.err, why)
    assert.equal(s.git(s.origin, 'rev-parse', 'main'), s.base)
  }
  const refused = 'FORCE_LAND_REFUSED branch=agents/tool reason=queue_unreadable: '
  await nothingLands(
    async () => (writeFileSync(s.queueFile, '{"entries"'), buildTip),
    new RegExp(`${refused}\\S`),
  )
  writeFileSync(s.queueFile, failed)
  const unwritable = `${s.queueFile}.tmp.${process.pid}` // where the queue is written before its rename
  mkdirSync(unwritable)
  await nothingLands(async () => buildTip, new RegExp(`${refused}.*EISDIR`))
  rmSync(unwritable, { recursive: true })
  assert.equal(readFileSync(s.queueFile, 'utf8'), failed)

  // The real verb, its queue unwritable from its own push on (the note on the ticket names its pid).
  const hook = join(s.origin, 'hooks', 'pre-receive')
  const pid = `$(sed -n 's/.*"claimedBy": \\([0-9]*\\).*/\\1/p' '${s.queueFile}')`
  writeFileSync(hook, `#!/bin/sh\nmkdir "${s.queueFile}.tmp.${pid}"\n`, { mode: 0o755 })
  const stuck = s.cli(BRANCH)
  assert.equal(stuck.status, 0, stuck.stderr)
  assert.match(stuck.stderr, /FORCE_LAND_SETTLE_DEFERRED branch=agents\/tool .*EISDIR/)
  assert.match(stuck.stderr, /FORCE_LANDED branch=agents\/tool/)
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), s.sha)
  assert.equal(readForceLandRows(s.stateDir).rows.length, 1)
  assert.deepEqual(readQueue(s.queueFile).entries, JSON.parse(failed).entries, 'failed as it was')
  const again = s.cli(BRANCH)
  assert.equal(again.status, 0, again.stderr)
  assert.match(again.stderr, /FORCE_LAND_RECONCILED branch=agents\/tool/)
  assert.equal(readForceLandRows(s.stateDir).rows.length, 1, 'one landing, one row')
})
