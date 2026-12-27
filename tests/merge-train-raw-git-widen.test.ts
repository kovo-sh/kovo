/**
 * The merge-train modules widened onto scripts/lib/merge-infra-git.mts: a git run that names no verdict (an exit git
 * does not document for that command, or a killed child) is an infra fault, never the verdict it used to settle.
 * Real repos with a `git` PATH shim that faults one subcommand (exit 128 or SIGKILL) and delegates every other call
 * to the real git; each fault case is paired with the unchanged real-verdict case.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { MERGE_STATUS } from '../scripts/lib/merge-status.mts'
import { repoRefusalIo } from '../scripts/lib/merge-train-head-refusal.mts'
import { rearmConflictRepairs } from '../scripts/lib/merge-train-orphan-budget.mts'
import { defaultRedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'
import {
  rebaseConflictSiblings,
  type SiblingRebaseQueue,
} from '../scripts/lib/merge-train-sibling-rebase.mts'
import { RETRY_BUDGET } from '../scripts/lib/merge-infra-verdict.mts'
import * as claims from '../scripts/lib/merge-train-queue.mjs'
import * as store from '../scripts/lib/merge-train-queue-store.mts'
import type { MergeTrainTicket } from '../scripts/lib/merge-train-queue-store.mts'
import * as settlement from '../scripts/lib/merge-train-settlement.mts'
import type { BatchRow, Settled } from '../scripts/lib/merge-train-speculative.mts'

const q = { ...claims, ...store, ...settlement }
const REAL_GIT = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
const IDENTITY = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
type Mode = 'exit128' | 'kill'

/** A repo on `main` with one commit, plus a `git` shim that faults subcommand `$KOVO_TEST_GIT_FAULT`. */
function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-raw-git-widen-'))
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  mkdirSync(repo)
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'git'),
    [
      '#!/bin/sh',
      'if [ -n "$KOVO_TEST_GIT_FAULT" ] && [ "$1" = "$KOVO_TEST_GIT_FAULT" ]; then',
      '  if [ "$KOVO_TEST_GIT_FAULT_MODE" = kill ]; then kill -9 $$; fi',
      '  echo "fatal: shim fault" >&2',
      '  exit 128',
      'fi',
      `exec ${JSON.stringify(REAL_GIT)} "$@"`,
      '',
    ].join('\n'),
  )
  chmodSync(join(bin, 'git'), 0o755)
  const saved = { ...process.env }
  Object.assign(process.env, IDENTITY, { PATH: `${bin}:${process.env.PATH ?? ''}` })
  t.after(() => {
    for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
    Object.assign(process.env, saved)
    rmSync(root, { recursive: true, force: true })
  })
  const git = (...args: string[]) =>
    execFileSync(REAL_GIT, args, {
      cwd: repo,
      encoding: 'utf8',
      env: { ...saved, ...IDENTITY },
    }).trim()
  const commit = (file: string, text: string, msg: string) => {
    mkdirSync(join(repo, file, '..'), { recursive: true })
    writeFileSync(join(repo, file), text)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit('a.txt', 'a\n', 'base')
  const fault = (sub: string | null, mode: Mode = 'exit128') => {
    if (sub === null) delete process.env.KOVO_TEST_GIT_FAULT
    else Object.assign(process.env, { KOVO_TEST_GIT_FAULT: sub, KOVO_TEST_GIT_FAULT_MODE: mode })
  }
  return { repo, git, commit, base, fault }
}

test('head refusal: a faulted main diff never keeps a head refused; real verdicts unchanged', t => {
  const { repo, commit, base, fault } = setup(t)
  const io = repoRefusalIo(repo)
  const file = 'tests/x.test.ts'
  assert.equal(io.mainTouched(base, [file]), false, 'main did not touch it: the refusal stands')
  commit(file, 'fixed\n', 'fix lands on main')
  assert.equal(io.mainTouched(base, [file]), true, 'main touched it: the refusal lifts')
  for (const mode of ['exit128', 'kill'] as const) {
    fault('diff', mode)
    assert.equal(
      io.mainTouched(base, ['tests/other.test.ts']),
      true,
      `${mode}: no verdict, the gate decides again`,
    )
  }
})

test('orphan budget: a faulted main diff keeps the conflict record (retried), a real diff re-arms', t => {
  const { repo, git, commit, base, fault } = setup(t)
  git('checkout', '-q', '-b', 'agents/s')
  const head = commit('c.txt', 'branch\n', 'branch')
  git('checkout', '-q', 'main')
  const entry = () => ({
    branch: 'agents/s',
    stream: 's',
    sha: head,
    state: 'failed',
    status: MERGE_STATUS.CONFLICT_DEFERRED,
    orphanRepairSha: head,
    orphanRepairAt: '2026-01-01T00:00:00.000Z',
    orphanRepairConflict: { mainSha: base, files: ['c.txt'] },
  })
  const run = (e: ReturnType<typeof entry>) => {
    const said: string[] = []
    let writes = 0
    const q = { entries: [{ ...e }] }
    rearmConflictRepairs({
      repo,
      file: 'unused',
      entries: [e] as never,
      withQueue: ((_f: string, mutate: (q: never) => unknown) => {
        writes += 1
        return mutate(q as never)
      }) as never,
      say: l => void said.push(l),
    })
    return { said, writes, queued: q.entries[0]! }
  }
  commit('c.txt', 'main\n', 'main changes the conflicting file')
  for (const mode of ['exit128', 'kill'] as const) {
    fault('diff', mode)
    const e = entry()
    const r = run(e)
    assert.equal(r.writes, 0, `${mode}: the queue record is never dropped on a fault`)
    assert.deepEqual(e.orphanRepairConflict, { mainSha: base, files: ['c.txt'] })
    assert.equal(r.said.length, 1)
    assert.match(r.said[0]!, /ORPHAN_REPAIR_REARM_UNREADABLE branch=agents\/s .* fault=/)
  }
  fault(null)
  const e = entry()
  const r = run(e)
  assert.equal(r.writes, 1, 'real verdict: main changed the conflicting file, re-armed')
  assert.equal(r.queued.orphanRepairConflict, undefined)
  assert.match(r.said.join('\n'), /ORPHAN_REPAIR_REARMED branch=agents\/s/)
})

test('sibling rebase: a faulted git step is an infra_fault row, never a kept conflict verdict', t => {
  const { repo, git, commit, fault } = setup(t)
  git('checkout', '-q', '-b', 'agents/sib')
  const sha = commit('s.txt', 'sib\n', 'sibling')
  git('checkout', '-q', 'main')
  const mainSha = commit('m.txt', 'main\n', 'main moves')
  const results: BatchRow[] = [{ branch: 'agents/sib', status: MERGE_STATUS.CONFLICT_DEFERRED }]
  for (const [sub, mode] of [
    ['merge-tree', 'exit128'],
    ['merge-tree', 'kill'],
    ['merge-base', 'exit128'],
    ['worktree', 'kill'],
  ] as const) {
    fault(sub, mode)
    const seen: BatchRow[][] = []
    const lines: string[] = []
    let failed = 0
    rebaseConflictSiblings(
      [{ branch: 'agents/sib', sha }],
      results,
      rows => {
        seen.push([...rows])
        return { landed: [], requeued: [], failed: [], stale: [] } satisfies Settled
      },
      {
        queue: {
          withQueue: () => assert.fail('nothing is published on a fault'),
          markFailed: () => ++failed > 0,
        },
        repo,
        file: 'unused',
        mainSha,
        log: l => void lines.push(l),
      },
    )
    assert.equal(failed, 0, `${sub}/${mode}: never settled failed`)
    const row = seen[0]![0] as BatchRow & { outcome?: string; fault?: string }
    assert.equal(row.outcome, 'infra_fault', `${sub}/${mode}: ${lines.join('\n')}`)
    assert.match(lines[0]!, /outcome=infra_fault .*git named no verdict/)
  }
})

test('red revert: a faulted base listing is inconclusive, never "the test file is absent on base"', async t => {
  const { repo, base, fault } = setup(t)
  const deps = await defaultRedRevertDeps(
    { repo, base: 'main', remoteGate: 'local', push: false },
    {
      lockFile: join(repo, 'unused.lock'),
      stateDir: repo,
      queueFile: join(repo, 'unused.json'),
      env: process.env,
      acquireLock: () => null,
      log: () => {},
      abortSignal: new AbortController().signal,
    },
  )
  for (const mode of ['exit128', 'kill'] as const) {
    fault('ls-tree', mode)
    await assert.rejects(
      deps.rerunOnBase({
        repo,
        baseSha: base,
        files: ['tests/x.test.ts'],
        scope: { kind: 'any' },
        ranOn: () => assert.fail('nothing runs on a fault'),
      }),
      // git's own non-verdict exit is `git_exit` (terminal once it repeats); a kill has no exit: inconclusive.
      (err: Error) =>
        new RegExp(`^${mode === 'exit128' ? 'git_exit' : 'inconclusive'}: `).test(err.message),
      mode,
    )
  }
})

test('sibling rebase: a checked-out branch is never moved, but its real conflict still fails at once', t => {
  const { repo, git, commit } = setup(t)
  const sibling = (name: string, file: string) => {
    git('checkout', '-q', '-b', name, 'main')
    const sha = commit(file, `${name}\n`, name)
    git('checkout', '-q', 'main')
    git('worktree', 'add', '-q', join(repo, '..', name.replace('/', '-')), name)
    return { branch: name, sha }
  }
  const clean = sibling('agents/clean', 'clean.txt')
  const clash = sibling('agents/clash', 'both.txt')
  const mainSha = commit('both.txt', 'main\n', 'main changes the same file')
  const failed: string[] = []
  const lines: string[] = []
  const settled = rebaseConflictSiblings(
    [clean, clash],
    [clean, clash].map(c => ({ branch: c.branch, status: MERGE_STATUS.CONFLICT_DEFERRED })),
    () => ({ landed: [], requeued: [clean.branch], failed: [], stale: [clash.branch] }),
    {
      queue: {
        withQueue: () => assert.fail('a checked-out branch ref is never moved'),
        markFailed: (branch, _sha, o) => failed.push(`${branch}: ${o.reason}`) > 0,
      },
      repo,
      file: 'unused',
      mainSha,
      log: l => void lines.push(l),
    },
  )
  assert.deepEqual(failed, [`agents/clash: conflicts with main ${mainSha.slice(0, 12)}: both.txt`])
  assert.deepEqual(settled, {
    landed: [],
    requeued: ['agents/clean'],
    failed: ['agents/clash'],
    stale: [],
  })
  assert.match(lines[0]!, /branch=agents\/clean outcome=batch_mate .*branch checked out at /)
})

test('sibling rebase: conflicts with batch mates alone never spend the re-queue budget; main is still the judge', t => {
  const { repo, git, commit } = setup(t)
  git('checkout', '-q', '-b', 'agents/sib')
  const sha = commit('both.txt', 'sibling\n', 'sibling')
  git('checkout', '-q', 'main')
  git('worktree', 'add', '-q', join(repo, '..', 'sib'), 'agents/sib')
  let mainSha = commit('m.txt', 'main\n', 'main moves elsewhere')
  const file = join(repo, '..', 'queue.json')
  q.enqueueBranch({ branch: 'agents/sib', sha }, { file })
  /** One consume cycle whose batch deferred the sibling: claim it, then settle through the real queue. */
  const deferOnce = () => {
    const claims = q.dequeueReadyBatch({ file })
    assert.deepEqual(
      claims.map(c => c.branch),
      ['agents/sib'],
    )
    rebaseConflictSiblings(
      claims,
      [{ branch: 'agents/sib', status: MERGE_STATUS.CONFLICT_DEFERRED }],
      rows => q.applyBatchResults(claims, rows, { file, mainSha }),
      { queue: q as unknown as SiblingRebaseQueue, repo, file, mainSha, log: () => {} },
    )
    const [e] = q.readQueue(file).entries as readonly (MergeTrainTicket & { reason?: string })[]
    return { state: e?.state, attempts: e?.attempts, status: e?.status, reason: e?.reason }
  }
  for (let i = 0; i <= RETRY_BUDGET; i++) {
    const { reason, ...rest } = deferOnce()
    assert.deepEqual(rest, { state: 'queued', attempts: 0, status: 'CONFLICT_BATCH_MATE' })
    assert.match(String(reason), /^conflicts only with a branch of its batch: merges onto main /)
  }
  // The mate lands: the same conflict is now with main, so the ticket fails at once and its repair starts.
  mainSha = commit('both.txt', 'mate\n', 'the batch mate lands')
  const after = deferOnce()
  assert.deepEqual([after.state, after.status], ['failed', 'CONFLICT_DEFERRED'])
  assert.match(String(after.reason), /^conflicts with main \w+: both\.txt$/)
})

test('sibling rebase: a generated file that cannot be regenerated fails a checked-out branch at once', t => {
  const { repo, git, commit } = setup(t)
  const pending = 'scripts/lossless-binding-pending.json'
  const tool = 'scripts/check-lossless-binding-firewall.ts'
  /** `agents/<name>` (checked out) and main both edit the generated file; `source` is its regen tool. */
  const settle = (name: string, source: string) => {
    commit(tool, source, `${name} tool`)
    commit(pending, '{"base":1}\n', `${name} base`)
    const branch = `agents/${name}`
    git('checkout', '-q', '-b', branch)
    const sha = commit(pending, '{"sibling":1}\n', name)
    git('checkout', '-q', 'main')
    git('worktree', 'add', '-q', join(repo, '..', name), branch)
    const mainSha = commit(pending, '{"main":1}\n', `main after ${name}`)
    const failed: string[] = []
    const lines: string[] = []
    rebaseConflictSiblings(
      [{ branch, sha }],
      [{ branch, status: MERGE_STATUS.CONFLICT_DEFERRED }],
      () => ({ landed: [], requeued: [branch], failed: [], stale: [] }),
      {
        queue: {
          withQueue: () => assert.fail('a checked-out branch ref is never moved'),
          markFailed: (_b, _sha, o) => failed.push(o.reason) > 0,
        },
        repo,
        file: 'unused',
        mainSha,
        log: l => void lines.push(l),
      },
    )
    return { failed, lines }
  }
  const refused = settle('refused', "console.error('FAIL: lossy read')\nprocess.exit(1)\n")
  assert.equal(refused.failed.length, 1, refused.lines.join('\n'))
  assert.match(
    refused.failed[0]!,
    /conflicts with main \w+: scripts\/lossless-binding-pending\.json/,
  )
  const write = `import { writeFileSync } from 'node:fs'\nwriteFileSync('${pending}', '{"merged":1}\\n')\n`
  const regenerable = settle('regenerable', write)
  assert.deepEqual(regenerable.failed, [])
  assert.match(regenerable.lines[0]!, /outcome=kept .*branch checked out at /)
})

test('sibling rebase: the new head starts with no infra faults of the old one', t => {
  const { repo, git, commit } = setup(t)
  const branch = 'agents/sib'
  git('checkout', '-q', '-b', branch)
  const sha = commit('sib.txt', 'sibling\n', 'sibling')
  git('checkout', '-q', 'main')
  const mainSha = commit('m.txt', 'main\n', 'main moves elsewhere')
  const file = join(repo, '..', 'queue.json')
  q.enqueueBranch({ branch, sha }, { file })
  const claims = q.dequeueReadyBatch({ file })
  const queue = q as unknown as SiblingRebaseQueue
  queue.withQueue(file, doc => Object.assign(doc.entries[0]!, { infraFaults: RETRY_BUDGET }))
  rebaseConflictSiblings(
    claims,
    [{ branch, status: MERGE_STATUS.CONFLICT_DEFERRED }],
    rows => q.applyBatchResults(claims, rows, { file, mainSha }),
    { queue, repo, file, mainSha, log: () => {} },
  )
  const [e] = q.readQueue(file).entries as readonly (MergeTrainTicket & { infraFaults?: number })[]
  assert.equal(e?.state, 'queued')
  assert.notEqual(e?.sha, sha)
  assert.equal(e?.infraFaults, 0)
})
