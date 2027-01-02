/**
 * TRAIN-UNVERIFIED-SOLO a: queued `unverified` tickets re-run their pre-enqueue check in the background
 * (merge-train-unverified-recheck.mts). While the re-check is pending the ticket never leads a claim, so the verified
 * tickets behind it batch; a pass makes it `verified`, no verdict again leaves it `unverified` (it gates alone and
 * never holds the claims behind it), a FAIL refuses it with a `--status` ledger row. Hermetic: temp queue dir, the
 * real queue lib + ledger.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { recheckUnverifiedTickets } from '../scripts/lib/merge-train-unverified-recheck.mts'
import { ORPHAN_REPAIR_STATUSES } from '../scripts/lib/merge-train-orphan-sweep.mts'
import type { FlakeRecheckVerdict } from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  containersLeftResult,
  deferredResult,
  preEnqueueStanding,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'

const GREEN_MAIN = async () => ({ kind: 'green', main: 'f'.repeat(40) }) as const

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}

const MAIN = 'f'.repeat(40)
const PASS: PreEnqueueResult = {
  ok: true,
  tsc: 'ok',
  elapsedMs: 0,
  selected: 0,
  deferredBuild: 0,
  selection: 'test',
}
const NO_HOST = deferredResult('setup', 'pre-enqueue unplaced: local_disabled', 0)
const CONTAINERS_LEFT = containersLeftResult('docker suites: a landing goes first', 0, MAIN)
const FAIL: PreEnqueueResult = {
  ok: false,
  reason: 'fast-test',
  detail: 'tests/a.test.ts failed',
  failedFiles: ['tests/a.test.ts'],
  firstError: 'not ok 1',
  elapsedMs: 0,
  selected: 1,
  deferredBuild: 0,
  selection: 'test',
}

const FILES = ['tests/a.test.ts']
const NO_FLAKE = (): FlakeRecheckVerdict => ({
  kind: 'still-failing',
  files: FILES,
  detail: 'not ok 1',
})

type Entry = {
  branch: string
  sha: string
  state: string
  status?: string
  preEnqueue?: { kind: string }
}
const shaOf = (i: number) => i.toString(16).padStart(40, '0')

/** A queue whose tickets (enqueue order) carry the given latest check result each. */
function queueOf(t: TestContext, results: readonly PreEnqueueResult[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-unverified-recheck-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const branches = results.map((r, i) => {
    const branch = `agents/t${i}`
    recordPreEnqueueVerdict(dir, {
      branch,
      sha: shaOf(i + 1),
      result: r,
      askedAt: new Date().toISOString(),
    })
    const now = () => new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString()
    q.enqueueBranch({ branch, sha: shaOf(i + 1), nonKernel: true }, { file, now })
    return branch
  })
  return { dir, file, branches }
}

const entries = (file: string): Entry[] => q.readQueue(file).entries
const factOf = (file: string, branch: string) =>
  entries(file).find(e => e.branch === branch)?.preEnqueue?.kind
const claim = (file: string): string[] =>
  q.dequeueReadyBatch({ file, soloSlots: 16 }).map((e: Entry) => e.branch)

test('(a) three unverified tickets ahead of five verified ones: the claim batches the five', async t => {
  const { file, branches } = queueOf(t, [NO_HOST, NO_HOST, NO_HOST, PASS, PASS, PASS, PASS, PASS])
  const lines: string[] = []
  let claimed: string[] = []
  await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: l => lines.push(l),
    flake: NO_FLAKE,
    check: () => {
      // The claim runs while the re-checks are pending (the background pass, the train claims meanwhile).
      if (claimed.length === 0) claimed = claim(file)
      return NO_HOST
    },
  })
  assert.deepEqual(claimed, branches.slice(3), 'the five verified tickets are claimed as one batch')
  const starts = lines.filter(l => l.startsWith('PRE_ENQUEUE_RECHECK start'))
  assert.equal(starts.length, 3, lines.join('\n'))
  assert.match(starts[0]!, /^PRE_ENQUEUE_RECHECK start branch=agents\/t0 sha=000000000000 /)
})

test('(b) a re-check pass turns a ticket verified and it batches on the next claim', async t => {
  const { file, branches } = queueOf(t, [NO_HOST, PASS, PASS])
  const lines: string[] = []
  const tally = await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: l => lines.push(l),
    flake: NO_FLAKE,
    check: () => PASS,
  })
  assert.equal(tally.verified, 1)
  assert.equal(factOf(file, branches[0]!), 'verified')
  assert.ok(
    lines.includes(`PRE_ENQUEUE_RECHECK verified branch=agents/t0 sha=${shaOf(1).slice(0, 12)}`),
  )
  assert.deepEqual(claim(file), branches, 'the re-verified lead batches with the verified tickets')
})

test('(c) a re-check that finds no host leaves it unverified: it gates alone, the rest claim behind it', async t => {
  const { file, branches } = queueOf(t, [NO_HOST, PASS, PASS])
  const lines: string[] = []
  const tally = await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: l => lines.push(l),
    flake: NO_FLAKE,
    check: () => NO_HOST,
  })
  assert.equal(tally.stillUnverified, 1)
  assert.equal(factOf(file, branches[0]!), 'unverified')
  assert.ok(lines.some(l => l.startsWith('PRE_ENQUEUE_RECHECK still_unverified branch=agents/t0 ')))
  assert.deepEqual(claim(file), [branches[0]], 'the unverified lead gates alone')
  assert.deepEqual(
    claim(file),
    branches.slice(1),
    'the verified tickets claim beside the unverified gate',
  )
})

test('re-checks run by queue priority, then oldest first, whatever the list order', async t => {
  const { file } = queueOf(t, [])
  const enqueue = (name: string, priority: string | undefined, minute: number) => {
    const now = () => new Date(Date.UTC(2026, 0, 1, 0, minute)).toISOString()
    const ticket = { branch: `agents/${name}`, sha: shaOf(minute + 1), nonKernel: true, priority }
    // An operator reason other than main-red: a critical ticket the emergency lane leaves to the re-check.
    const reason = priority === 'critical' ? { criticalReason: 'merge-infra' } : {}
    recordPreEnqueueVerdict(dirname(file), { ...ticket, result: NO_HOST, askedAt: now() })
    q.enqueueBranch({ ...ticket, ...reason }, { file, now })
  }
  enqueue('low-old', 'low', 0)
  enqueue('low-new', 'low', 1)
  enqueue('normal', undefined, 2)
  enqueue('high-new', 'high', 5)
  enqueue('high-old', 'high', 3)
  enqueue('critical', 'critical', 6)
  const checked: string[] = []
  await recheckUnverifiedTickets({
    ...{ file, mainHealth: GREEN_MAIN, mainSha: MAIN, say: () => {}, flake: NO_FLAKE },
    check: h => (checked.push(h.branch.slice('agents/'.length)), NO_HOST),
  })
  assert.deepEqual(checked, ['critical', 'high-old', 'high-new', 'normal', 'low-old', 'low-new'])
})

test('a ticket whose container suites alone gave way is never re-checked, and a re-check may end so', async t => {
  const { dir, file, branches } = queueOf(t, [CONTAINERS_LEFT, NO_HOST, PASS])
  assert.equal(factOf(file, branches[0]!), 'containers_left')
  const pass = async () => {
    const checked: string[] = []
    const check = ({ branch }: { readonly branch: string }) => (
      checked.push(branch),
      CONTAINERS_LEFT
    )
    const at = { file, mainHealth: GREEN_MAIN, mainSha: MAIN, say: () => {}, flake: NO_FLAKE }
    return { tally: await recheckUnverifiedTickets({ ...at, check }), checked }
  }
  const first = await pass()
  assert.deepEqual(first.checked, [branches[1]])
  assert.deepEqual([first.tally.containersLeft, first.tally.stillUnverified], [1, 0])
  assert.equal(factOf(file, branches[1]!), 'containers_left')
  assert.deepEqual((await pass()).checked, [], 'nor by the next pass')
  assert.deepEqual(claim(file), branches, 'they batch with the verified ticket')

  // It clears no failure of the same head against the same main, and a row it cannot be read from re-checks.
  const sha = shaOf(9)
  const branch = 'agents/red'
  for (const result of [{ ...FAIL, testedMain: MAIN }, CONTAINERS_LEFT])
    recordPreEnqueueVerdict(dir, { branch, sha, result, askedAt: new Date().toISOString() })
  const row = join(dir, 'pre-enqueue-verdicts', `${encodeURIComponent(branch)}@${sha}.json`)
  const { verdict, ...rest } = JSON.parse(readFileSync(row, 'utf8'))
  assert.equal(verdict.kind, 'failed')
  writeFileSync(row, JSON.stringify({ ...rest, verdict: { kind: 'containers_left' } }))
  const standing = preEnqueueStanding(dir, branch, sha)
  assert.equal(standing.kind === 'admitted' && standing.fact.kind, 'unverified')
})

const X = 'agents/x'
const DOCKER_FAIL: PreEnqueueResult = {
  ...{ ...FAIL, reason: 'docker-suite', failedFiles: ['tests/s-docker.test.ts'] },
  testedMain: 'e'.repeat(40), // an older main: the head is not refused
}
/** One background re-check in which every check ends with `result`. */
const recheck = (file: string, result: PreEnqueueResult, lines: string[] = []) =>
  recheckUnverifiedTickets({
    ...{ file, mainHealth: GREEN_MAIN, mainSha: MAIN, flake: NO_FLAKE },
    ...{ say: (l: string) => void lines.push(l), check: () => result },
  })

test('a container failure outlives checks that gave way, new heads and the pass of another head', async t => {
  const { dir, file } = queueOf(t, [])
  const record = (i: number, result: PreEnqueueResult) =>
    recordPreEnqueueVerdict(dir, {
      branch: X,
      sha: shaOf(i),
      result,
      askedAt: new Date().toISOString(),
    })
  const enqueue = (i: number) => {
    q.enqueueBranch({ branch: X, sha: shaOf(i), nonKernel: true }, { file })
    return factOf(file, X)
  }
  record(1, DOCKER_FAIL)
  record(1, CONTAINERS_LEFT)
  assert.equal(enqueue(1), 'unverified')
  record(1, CONTAINERS_LEFT)
  assert.equal(enqueue(1), 'unverified', 'a second check that gave way')
  record(2, CONTAINERS_LEFT)
  assert.equal(enqueue(2), 'unverified', 'a new head')
  // A failure on other tests, and its flake retry, never came to the containers.
  const head = { branch: X, sha: shaOf(3) }
  record(3, { ...FAIL, testedMain: 'e'.repeat(40) })
  const flake = recordFlakeRecheckOutcome(dir, head, { files: FILES }, { kind: 'passed' })
  assert.equal(flake.kind, 'ledgered')
  record(3, CONTAINERS_LEFT)
  assert.equal(enqueue(3), 'unverified')
  const lines: string[] = []
  const again = await recheck(file, CONTAINERS_LEFT, lines)
  assert.deepEqual([again.stillUnverified, again.containersLeft], [1, 0], lines.join('\n'))
  assert.equal(factOf(file, X), 'unverified')
  assert.equal((await recheck(file, PASS)).verified, 1)
  record(4, CONTAINERS_LEFT)
  assert.equal(enqueue(4), 'unverified', 'head 3 passed, this one did not')
})

test('no landing or drop closes a container failure; one that cannot be read stands', t => {
  const fact = (then: (dir: string, file: string) => void) => {
    const { dir, file } = queueOf(t, [])
    recordPreEnqueueVerdict(dir, {
      branch: X,
      sha: shaOf(1),
      result: DOCKER_FAIL,
      askedAt: new Date().toISOString(),
    })
    then(dir, file)
    recordPreEnqueueVerdict(dir, {
      branch: X,
      sha: shaOf(2),
      result: CONTAINERS_LEFT,
      askedAt: new Date().toISOString(),
    })
    const standing = preEnqueueStanding(dir, X, shaOf(2))
    return standing.kind === 'admitted' && standing.fact.kind
  }
  const landed = (updatedAt: string) => (_dir: string, file: string) => {
    const ticket = { branch: X, sha: shaOf(1), state: 'landed', updatedAt }
    writeFileSync(file, JSON.stringify({ entries: [ticket] }))
  }
  assert.equal(
    fact(() => {}),
    'unverified',
  )
  assert.equal(fact(landed(new Date(Date.now() + 60_000).toISOString())), 'unverified')
  assert.equal(fact(landed('2026-01-01T00:00:00.000Z')), 'unverified', 'it landed before')
  assert.equal(
    fact((_dir, file) => q.dropBranch(X, 'not needed', file)),
    'unverified',
  )
  const damaged = (dir: string) => {
    const at = join(dir, 'pre-enqueue-open-container-failures')
    mkdirSync(at, { recursive: true })
    writeFileSync(join(at, `${encodeURIComponent(X)}.json`), '{"at":')
  }
  assert.equal(fact(damaged), 'unverified')
})

test('after a gate failure of an earlier head, containers that gave way stay unverified until they pass', async t => {
  for (const conflictBetween of [false, true]) {
    const { dir, file } = queueOf(t, [PASS])
    const branch = 'agents/t0'
    const enqueue = (i: number, result: PreEnqueueResult) => {
      recordPreEnqueueVerdict(dir, {
        branch,
        sha: shaOf(i),
        result,
        askedAt: new Date().toISOString(),
      })
      q.enqueueBranch({ branch, sha: shaOf(i), nonKernel: true }, { file })
      return factOf(file, branch)
    }
    const settle = (status: string) =>
      q.applyBatchResults(q.dequeueReadyBatch({ file, soloSlots: 4 }), [{ branch, status }], {
        ...{ file, mainSha: MAIN },
      })
    settle('GATE_FAILED')
    if (conflictBetween) {
      enqueue(11, PASS)
      // A conflict replaces the ticket's record of the gate failure.
      assert.equal(
        q.markFailed(branch, shaOf(11), { file, mainSha: MAIN, status: 'CONFLICT_DEFERRED' }),
        true,
      )
    }
    assert.equal(enqueue(12, CONTAINERS_LEFT), 'unverified')
    assert.equal(enqueue(12, CONTAINERS_LEFT), 'unverified', 'the same head enqueued again')
    assert.equal((await recheck(file, CONTAINERS_LEFT)).stillUnverified, 1)
    assert.equal(factOf(file, branch), 'unverified')
    assert.equal((await recheck(file, PASS)).verified, 1)
    assert.equal(factOf(file, branch), 'verified')
  }
})

test('(d) a re-check FAIL refuses the ticket with a --status ledger row', async t => {
  const { dir, file, branches } = queueOf(t, [NO_HOST, PASS])
  const lines: string[] = []
  const tally = await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: l => lines.push(l),
    flake: NO_FLAKE,
    check: () => FAIL,
  })
  assert.equal(tally.refused, 1)
  const e = entries(file).find(x => x.branch === branches[0])!
  assert.equal(e.state, 'failed')
  assert.ok(
    lines.some(l =>
      /^PRE_ENQUEUE_RECHECK refused branch=agents\/t0 .*ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/.test(l),
    ),
  )
  const rows = readFileSync(join(dir, 'dispatch-rejections.jsonl'), 'utf8').trim().split('\n')
  const row = JSON.parse(rows.at(-1)!)
  assert.deepEqual(
    [row.kind, row.branch, row.sha],
    ['ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL', branches[0], shaOf(1)],
  )
  assert.deepEqual(claim(file), [branches[1]], 'the refused ticket is never claimed')
})

test('(e) a re-check FAIL of an untouched test whose flake retry recovers on the same head is verified', async t => {
  const { dir, file, branches } = queueOf(t, [NO_HOST, PASS])
  const lines: string[] = []
  const seen: string[] = []
  const tally = await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: l => lines.push(l),
    check: () => FAIL,
    flake: (head, failed) => {
      seen.push(`${head.branch}@${head.sha} ${failed.ok ? 'pass' : failed.reason}`)
      const verdict = { kind: 'recovered', files: FILES } as const
      recordFlakeRecheckOutcome(dir, head, verdict, { kind: 'passed' })
      return verdict
    },
  })
  assert.deepEqual(seen, [`${branches[0]}@${shaOf(1)} fast-test`], 'the FAIL gets one flake retry')
  assert.deepEqual([tally.verified, tally.refused], [1, 0], lines.join('\n'))
  assert.equal(factOf(file, branches[0]!), 'verified')
  let rows = ''
  try {
    rows = readFileSync(join(dir, 'dispatch-rejections.jsonl'), 'utf8')
  } catch (err) {
    assert.equal((err as NodeJS.ErrnoException).code, 'ENOENT')
  }
  assert.doesNotMatch(rows, /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/)
  assert.deepEqual(claim(file), branches, 'the recovered ticket batches with the verified one')
})

test('(f) a load-flake retry defers the FAIL: the ticket stays unverified, never refused', async t => {
  const { dir, file, branches } = queueOf(t, [NO_HOST, PASS])
  const tally = await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: () => {},
    check: () => FAIL,
    flake: head => {
      const verdict = { kind: 'load-flake', files: FILES, detail: 'pool saturated' } as const
      recordFlakeRecheckOutcome(dir, head, verdict, {
        kind: 'inconclusive',
        diagnostic: 'load flake',
      })
      return verdict
    },
  })
  assert.deepEqual([tally.stillUnverified, tally.refused], [1, 0])
  assert.equal(entries(file).find(x => x.branch === branches[0])!.state, 'queued')
  assert.equal(factOf(file, branches[0]!), 'unverified')
})

test('(g) a recovered retry ledgered on a moved head or a throwing retry leaves the FAIL standing: refused', async t => {
  const flakes: Array<(dir: string) => FlakeRecheckVerdict> = [
    dir => {
      const verdict = { kind: 'recovered', files: FILES } as const
      recordFlakeRecheckOutcome(dir, { branch: 'agents/t0', sha: 'e'.repeat(40) }, verdict, {
        kind: 'passed',
      })
      return verdict
    },
    () => {
      throw new Error('scratch worktree unavailable')
    },
  ]
  for (const [i, flake] of flakes.entries()) {
    const { dir, file, branches } = queueOf(t, [NO_HOST, PASS])
    const lines: string[] = []
    const tally = await recheckUnverifiedTickets({
      file,
      mainHealth: GREEN_MAIN,
      mainSha: MAIN,
      say: l => lines.push(l),
      check: () => FAIL,
      flake: () => flake(dir),
    })
    assert.equal(tally.refused, 1, lines.join('\n'))
    assert.equal(entries(file).find(x => x.branch === branches[0])!.state, 'failed')
    if (i === 1) assert.ok(lines.some(l => l.startsWith('PRE_ENQUEUE_RECHECK flake_retry_error ')))
  }
})

test('a pending re-check whose owner died reverts to unverified and gates alone', t => {
  const { file, branches } = queueOf(t, [NO_HOST, PASS])
  const dead = spawnSync(process.execPath, ['-e', '0']).pid
  q.withQueue(file, (s: { entries: Entry[] }) => {
    s.entries[0]!.preEnqueue = {
      kind: 'recheck_pending',
      since: '2026-01-01T00:00:00.000Z',
      pid: dead,
      diagnostic: 'setup pre-enqueue unplaced: local_disabled',
    } as Entry['preEnqueue']
  })
  assert.deepEqual(claim(file), [branches[0]], 'a dead re-check never parks the ticket')
  assert.equal(factOf(file, branches[0]!), 'unverified')
})

test('a pending re-check whose live PID carries a foreign boot identity (reused) reverts to unverified', t => {
  const { file, branches } = queueOf(t, [NO_HOST, PASS])
  const live = bootIdentity(process.pid)
  const pend = (owner: unknown) =>
    q.withQueue(file, (s: { entries: Entry[] }) => {
      s.entries[0]!.preEnqueue = {
        kind: 'recheck_pending',
        since: '2026-01-01T00:00:00.000Z',
        pid: process.pid,
        owner,
        diagnostic: 'setup pre-enqueue unplaced: local_disabled',
      } as Entry['preEnqueue']
    })
  // Control: the same live PID with its own recorded identity keeps the ticket parked.
  pend(live)
  assert.equal(
    q.claimableCount(file),
    1,
    'a live owner parks the ticket (only the verified one is claimable)',
  )
  assert.equal(factOf(file, branches[0]!), 'recheck_pending')
  // The PID is live but now names another process (another start time): the crashed owner is dead.
  pend({ ...live, pidStart: String(Number(live.pidStart ?? '0') + 1) })
  assert.equal(q.claimableCount(file), 2, 'the reused-PID ticket is claimable again')
  assert.deepEqual(claim(file), [branches[0]], 'a reused PID never keeps the ticket pending')
  assert.equal(factOf(file, branches[0]!), 'unverified')
})

/**
 * A new head enqueued over an in-flight ticket whose claimant lives (merge-train-superseded-claim.mts): the old-head
 * gate keeps running, so its claim stays visible. `ppid` (the test runner) is a live claimant other than this process.
 */
function supersededFixture(t: TestContext, oldHead: PreEnqueueResult) {
  const { dir, file, branches } = queueOf(t, [oldHead])
  const [a] = branches as [string]
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 16, claimant: process.ppid })
  assert.deepEqual(
    claimed.map((e: Entry) => e.branch),
    [a],
  )
  recordPreEnqueueVerdict(dir, {
    branch: 'agents/b',
    sha: shaOf(9),
    result: PASS,
    askedAt: new Date().toISOString(),
  })
  recordPreEnqueueVerdict(dir, {
    branch: a,
    sha: shaOf(8),
    result: PASS,
    askedAt: new Date().toISOString(),
  })
  q.enqueueBranch({ branch: 'agents/b', sha: shaOf(9), nonKernel: true }, { file })
  assert.equal(
    q.enqueueBranch({ branch: a, sha: shaOf(8), nonKernel: true }, { file }).enqueued,
    true,
  )
  const superseded = () =>
    (entries(file).find(e => e.branch === a) as Entry & { supersededClaim: unknown })
      .supersededClaim
  return { file, a, claimed, superseded }
}

test('an unverified old-head gate keeps only its own branch queued after it is re-enqueued at a new head', t => {
  const { file, a, claimed, superseded } = supersededFixture(t, NO_HOST)
  assert.notEqual(superseded(), null)
  assert.equal(q.claimableCount(file), 1)
  assert.deepEqual(claim(file), ['agents/b'], 'the other ticket claims beside the unverified gate')
  // The old gate settles at its own (now stale) head: the claim ends and the new head is claimable.
  const out = q.applyBatchResults(claimed, [{ branch: a, status: 'MERGED' }], {
    file,
    mainSha: MAIN,
  })
  assert.deepEqual(out.stale, [a])
  assert.equal(superseded(), null)
  assert.deepEqual(claim(file), [a])
})

test('a verified old-head gate keeps only its own branch queued until its claimant is gone', t => {
  const { file, a, superseded } = supersededFixture(t, PASS)
  assert.deepEqual(claim(file), ['agents/b'], 'the new head never gates beside the old one')
  const live = bootIdentity(process.ppid)
  q.withQueue(file, (s: { entries: (Entry & { supersededClaim: { claimOwner: unknown } })[] }) => {
    const e = s.entries.find(x => x.branch === a)!
    e.supersededClaim.claimOwner = { ...live, pidStart: String(Number(live.pidStart ?? '0') + 1) }
  })
  assert.deepEqual(claim(file), [a], 'a reused claimant PID never keeps the new head parked')
  assert.equal(superseded(), null)
})

test('a queuedOnly markFailed at the superseded sha never ends the live old-head claim', t => {
  const { file, a, claimed, superseded } = supersededFixture(t, PASS)
  // The queued-recheck refuses a@H1 after the claim: not the claimant, so the old gate stays held.
  assert.equal(q.markFailed(a, shaOf(1), { file, mainSha: MAIN, queuedOnly: true }), false)
  assert.notEqual(superseded(), null, 'a non-claimant settle never ends the claim')
  assert.deepEqual(claim(file), ['agents/b'], 'the new head never gates beside the live old gate')
  // The claimant's own settle still ends it.
  q.applyBatchResults(claimed, [{ branch: a, status: 'MERGED' }], { file, mainSha: MAIN })
  assert.equal(superseded(), null)
  assert.deepEqual(claim(file), [a])
})

for (const [reason, status] of [
  ['conflict', 'CONFLICT_DEFERRED'],
  ['static', 'STATIC_COLLISION'],
] as const)
  test(`(h) a refused ticket settles where the orphan repair sweep finds it: ${reason} is ${status}`, async t => {
    const { file, branches } = queueOf(t, [NO_HOST])
    await recheckUnverifiedTickets({
      file,
      mainHealth: GREEN_MAIN,
      mainSha: MAIN,
      say: () => {},
      flake: NO_FLAKE,
      check: () => ({ ...FAIL, reason }),
    })
    const e = entries(file).find(x => x.branch === branches[0])
    assert.deepEqual([e?.state, e?.status], ['failed', status])
    assert.ok(ORPHAN_REPAIR_STATUSES.includes(status))
  })
