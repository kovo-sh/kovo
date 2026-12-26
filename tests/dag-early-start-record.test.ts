/**
 * An early-started branch whose upstream never landed: however it is dispatched or enqueued again, the enqueued diff
 * holds no upstream content or the enqueue is refused with the command that fixes it. Real git repos, the real
 * dispatcher, the real queue CLI and the real resolve CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { replayOwnChange } from '../scripts/lib/kovo-dispatch-dag-early-replay.mts'
import { createEarlyStarts } from '../scripts/lib/kovo-dispatch-dag-early-start.mts'
import { resolveMergeTrainQueueDir } from '../scripts/lib/kovo-state-dir.mts'
import { enqueueBranch } from '../scripts/lib/merge-train-queue.mjs'
import { handOffMovedHead } from '../scripts/lib/merge-train-requeue-moved-head.mts'
import {
  DOWN,
  fixture,
  gitPort,
  row,
  run,
  UP,
  whenLine,
  writes,
} from './helpers/dag-early-start-fixture.ts'

type Fixture = ReturnType<typeof fixture>
const B = 'agents/down'
const REFS = 'refs/kovo/early-start'
const FAIL = { exit: 1, status: 'DROPPED', line: 'merge-train: DROPPED agents/up' }
const script = (rel: string) => fileURLToPath(new URL(`../scripts/${rel}`, import.meta.url))

const head = (f: Fixture, branch = B) => f.git(f.repo, 'rev-parse', branch)
const own = (f: Fixture, branch = B) =>
  f.git(f.repo, 'diff', '--name-only', `main...${branch}`).split('\n').filter(Boolean)
const records = (f: Fixture) => f.git(f.repo, 'for-each-ref', '--format=%(refname)', REFS)
const queueFile = (f: Fixture) => join(f.root, 'queue', 'merge-train-queue.json')
const enqueue = (f: Fixture, branch = B) =>
  enqueueBranch(
    { branch, sha: head(f, branch), nonKernel: true },
    { file: queueFile(f), env: f.env, repo: f.repo },
  )
function cli(f: Fixture, rel: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [script(rel), ...args], {
    cwd: f.repo,
    env: f.env,
    encoding: 'utf8',
  })
  return { code: r.status, err: r.stderr }
}
const resolveCli = (f: Fixture, ...args: string[]) =>
  cli(f, 'lib/kovo-dispatch-dag-early-resolve.mts', '--branch', B, '--repo', f.repo, ...args)

/** `down` starts on the checked `up`, whose landing then fails for good. */
async function upstreamDropped(f: Fixture, downFiles: Record<string, string>) {
  const started = whenLine(/DAG_EARLY_START id=down/)
  return run(f, {
    jobs: [UP, DOWN],
    work: {
      up: writes({ 'docs/up.md': 'up\n', 'docs/up2.md': 'up\n' }, 'up'),
      down: writes(downFiles, 'down'),
    },
    landing: { up: { when: started.seen, fail: FAIL } },
    onLine: started.onLine,
  })
}

/** What a dispatcher killed while the early-started worker runs leaves behind: the record and the worker's branch. */
async function killedMidRun(f: Fixture, downFiles: Record<string, string>) {
  const wtUp = join(f.root, 'wt/up')
  f.git(f.repo, 'worktree', 'add', '-q', '-b', 'agents/up', wtUp, f.base)
  const sha = f.put(wtUp, { 'docs/up.md': 'up\n', 'docs/up2.md': 'up\n' }, 'up')
  const starts = createEarlyStarts({
    repoRoot: f.repo,
    git: gitPort(f),
    say: () => {},
    kernelScope: () => ({ touchesKernel: false }),
    env: f.env,
    now: Date.now,
  })
  const opened = await starts.open('down', 'down', {
    unlanded: [{ id: 'up', branch: 'agents/up', sha }],
    upstreams: new Promise(() => {}),
    setChecked: () => {},
  })
  assert.ok(opened.kind === 'run')
  const { headSha } = opened.nodeStart.context({ headSha: f.base, landingSha: f.base })
  assert.equal(records(f), `${REFS}/${B}/base`, 'recorded before the worker runs')
  const wt = join(f.root, 'wt/down')
  f.git(f.repo, 'worktree', 'add', '-q', '-b', B, wt, headSha)
  assert.equal(existsSync(join(wt, 'docs/up.md')), true)
  f.put(wt, downFiles, 'down')
  return { wt, startBase: headSha }
}

describe('early-start record', { concurrency: true }, () => {
  it('upstream dropped: the own change is kept on main, and a re-dispatch alone lands only it', async () => {
    const f = fixture()
    const r = await upstreamDropped(f, { 'docs/down.md': 'down\n' })
    assert.match(row(r, 'down'), /skipped-upstream-failed .*own change kept on main/)
    assert.equal(r.enqueued.down, undefined)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(records(f), '')
    const again = await run(f, {
      jobs: [{ stream: 'down' }],
      work: { down: writes({ 'docs/more.md': 'more\n' }, 'more') },
    })
    assert.equal(again.code, 0, again.log)
    assert.deepEqual(again.enqueued.down?.files, ['docs/down.md', 'docs/more.md'])
  })

  it('upstream dropped and the own change needs it: branch and record stay, every way in is refused', async () => {
    const f = fixture()
    const r = await upstreamDropped(f, { 'docs/up.md': 'up, edited\n', 'docs/down.md': 'down\n' })
    assert.match(row(r, 'down'), /branch still holds upstream code; fix: node scripts\/lib\//)
    assert.match(r.log, /DAG_EARLY_UNRESOLVED id=down .*conflict: docs\/up\.md/)
    const tip = head(f)

    const again = await run(f, { jobs: [{ stream: 'down' }], work: {} })
    assert.notEqual(again.code, 0)
    assert.match(again.log, /EARLY_START_UNRESOLVED job=down/)
    assert.equal(again.enqueued.down, undefined)

    const direct = enqueue(f)
    assert.equal(direct.enqueued, false)
    assert.match(
      String(direct.refused),
      /ENQUEUE_REFUSED_EARLY_START .*early-resolve\.mts --branch/,
    )

    writeFileSync(
      join(resolveMergeTrainQueueDir(f.env), 'merge-train-host.json'),
      JSON.stringify({ host: hostname(), ssh: hostname(), repo: f.repo }),
    )
    const manual = cli(f, 'lib/merge-train-queue.mjs', 'enqueue', '--branch', B, '--skip-check')
    assert.equal(manual.code, 1, manual.err)
    assert.match(manual.err, /ENQUEUE_REFUSED_EARLY_START/)
    assert.equal(head(f), tip, 'nothing moved')

    // The printed command, then the hand-made resolution it asks for.
    const first = resolveCli(f)
    assert.equal(first.code, 1)
    assert.match(first.err, /conflicts with main in docs\/up\.md/)
    const early = resolveCli(f, '--resolved', tip)
    assert.equal(early.code, 1, 'a head that still holds upstream files is no resolution')
    assert.match(early.err, /docs\/up2\.md/)
    const wt = join(f.root, 'wt/down')
    f.git(wt, 'reset', '-q', '--hard', 'main')
    const fixed = f.put(wt, { 'docs/down.md': 'down\n' }, 'down without up')
    assert.equal(enqueue(f).enqueued, false, 'the record still decides')
    const done = resolveCli(f, '--resolved', fixed)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(enqueue(f).enqueued, true)
  })

  it('killed between start and finish: a new DAG with a rewritten upstream lands only the own change', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    assert.equal(enqueue(f).enqueued, false)
    const r = await run(f, {
      jobs: [{ stream: 'other' }, { ...DOWN, dependsOn: ['other'] }],
      work: {
        other: writes({ 'docs/up.md': 'rewritten\n' }, 'up, rewritten'),
        down: writes({ 'docs/more.md': 'more\n' }, 'more'),
      },
    })
    assert.equal(r.code, 0, r.log)
    assert.match(r.log, /EARLY_START_REPLAYED job=down/)
    assert.deepEqual(r.enqueued.down?.files, ['docs/down.md', 'docs/more.md'])
    assert.equal(f.git(f.repo, 'show', 'main:docs/up.md'), 'rewritten')
    assert.throws(() => f.git(f.repo, 'cat-file', '-e', 'main:docs/up2.md'))
  })

  it('a dry run replays nothing', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    const tip = head(f)
    await run(f, { jobs: [{ stream: 'down' }], work: {}, argv: ['--dry-run'] })
    assert.equal(head(f), tip)
    assert.notEqual(records(f), '')
  })

  it('the orphan-repair and moved-head hand-offs are refused until the branch is replayed', async () => {
    const f = fixture()
    const { wt } = await killedMidRun(f, { 'docs/down.md': 'down\n' })
    const failed = { branch: B, sha: f.base, stream: 'down', state: 'failed' }
    const cur = { ...failed, status: null, reason: '', logPath: null, updatedAt: '' }
    const say = () => {}
    const at = { repo: f.repo, file: queueFile(f), env: f.env, nowMs: 0, say }
    const dispatchedAt = new Date().toISOString()
    for (const as of [
      { kind: 'orphan_repair', binding: { branch: B, dispatchedAt } },
      { kind: 'moved_head', by: 'orphan-sweep' },
    ] as const) {
      const r = handOffMovedHead(cur, head(f), { ...at, as })
      assert.equal(r.kind, 'unqueued')
      assert.match(r.kind === 'unqueued' ? r.why : '', /ENQUEUE_REFUSED_EARLY_START/)
    }
    // A rebase copies the upstream commits: refused until the operator names the copy the own change starts after.
    f.put(f.repo, { 'docs/moved.md': 'main moved\n' }, 'main moved')
    f.git(wt, 'rebase', '-q', 'main')
    assert.equal(enqueue(f).enqueued, false)
    assert.equal(resolveCli(f).code, 1)
    const done = resolveCli(f, '--resolved', head(f), '--own-base', `${B}^`)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
  })

  it('an unreadable record refuses; the command recovers from the history or a checked head', async () => {
    const f = fixture()
    const { wt } = await killedMidRun(f, { 'docs/down.md': 'down\n' })
    const file = join(f.repo, '.git', REFS, B, 'base')
    const good = f.git(f.repo, 'rev-parse', `${REFS}/${B}/base`)
    for (const broken of ['garbage\n', `${'1'.repeat(40)}\n`, `${f.base}\n`]) {
      writeFileSync(file, broken)
      assert.match(String(enqueue(f).refused), /record unreadable/, broken)
    }
    writeFileSync(file, 'garbage\n')
    const healed = resolveCli(f)
    assert.equal(healed.code, 0, healed.err)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(enqueue(f).enqueued, true)

    // Same, with a history that no longer names the start base.
    f.git(f.repo, 'update-ref', `${REFS}/${B}/base`, good)
    writeFileSync(file, 'garbage\n')
    f.put(wt, { 'docs/more.md': 'more\n' }, 'more')
    const asked = resolveCli(f)
    assert.equal(asked.code, 1)
    assert.match(asked.err, /--resolved \$\(git rev-parse agents\/down\)/)
    const done = resolveCli(f, '--resolved', head(f))
    assert.equal(done.code, 0, done.err)
    assert.equal(enqueue(f).enqueued, true)
  })

  it('a retry cut from the old head is refused after the record is gone, and replays the same way', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    f.git(f.repo, 'branch', `${B}-r2`, B)
    assert.equal(resolveCli(f).code, 0)
    assert.equal(records(f), '')
    assert.match(String(enqueue(f, `${B}-r2`).refused), /ENQUEUE_REFUSED_EARLY_START/)
    const r = await run(f, {
      jobs: [{ stream: 'down-r2' }],
      work: { 'down-r2': writes({ 'docs/more.md': 'more\n' }, 'more') },
    })
    assert.equal(r.code, 0, r.log)
    assert.deepEqual(r.enqueued['down-r2']?.files, ['docs/down.md', 'docs/more.md'])
  })

  it('clean twins: the upstream itself and an unrelated branch enqueue beside a live record', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    assert.equal(enqueue(f, 'agents/up').enqueued, true)
    const wt = join(f.root, 'wt/x')
    f.git(f.repo, 'worktree', 'add', '-q', '-b', 'agents/down-x', wt, f.base)
    f.put(wt, { 'docs/x.md': 'x\n' }, 'x')
    assert.equal(enqueue(f, 'agents/down-x').enqueued, true)
  })

  it('a tip rebuilt without the start base never reverts the landed upstream', async () => {
    const f = fixture()
    const { wt } = await killedMidRun(f, { 'docs/down.md': 'down\n' })
    f.git(wt, 'reset', '-q', '--hard', f.base)
    const tip = f.put(wt, { 'docs/down.md': 'down\n' }, 'down, rebuilt')
    f.git(f.repo, 'merge', '-q', '--no-ff', '-m', 'Merge agents/up', 'agents/up')

    const asked = resolveCli(f)
    assert.equal(asked.code, 1, asked.err)
    assert.match(
      asked.err,
      /no longer holds the start base .*--resolved \$\(git rev-parse agents\/down\)/,
    )
    const again = await run(f, { jobs: [{ stream: 'down' }], work: {} })
    assert.match(again.log, /EARLY_START_UNRESOLVED job=down/)
    assert.equal(head(f), tip, 'nothing moved')
    assert.equal(enqueue(f).enqueued, false)

    const done = resolveCli(f, '--resolved', tip)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(f.git(f.repo, 'show', `${B}:docs/up.md`), 'up')
    assert.equal(enqueue(f).enqueued, true)
  })

  it('a rebase onto an older main reverts nothing main has; an amended start base is refused', async () => {
    const f = fixture()
    const older = f.base
    f.put(f.repo, { 'docs/newer.md': 'newer\n' }, 'newer main')
    const { wt, startBase } = await killedMidRun(f, { 'docs/down.md': 'down\n' })
    f.git(wt, 'rebase', '-q', '--onto', older, 'main')
    assert.equal(existsSync(join(wt, 'docs/newer.md')), false)
    const done = resolveCli(f, '--resolved', head(f), '--own-base', `${B}^`)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(f.git(f.repo, 'show', '-s', '--format=%B', B), 'down')

    f.git(wt, 'reset', '-q', '--hard', startBase)
    writeFileSync(join(wt, 'docs/down.md'), 'amended\n')
    f.git(wt, 'add', '-A')
    f.git(wt, 'commit', '-q', '--amend', '--no-edit')
    const at = {
      repoRoot: f.repo,
      branch: B,
      worktree: wt,
      startBase,
      landedMain: null,
      ownBase: null,
    }
    const tip = head(f)
    assert.equal(replayOwnChange(gitPort(f), at).kind, 'fault', 'own work is never dropped')
    assert.equal(head(f), tip)
  })

  it('a tip merged with the landed main keeps no upstream file main dropped', async () => {
    const f = fixture()
    const { wt, startBase } = await killedMidRun(f, { 'docs/up.md': 'up, edited\n' })
    const landedMain = f.put(f.repo, { 'docs/up.md': 'final\n' }, 'up landed without up2')
    assert.throws(() => f.git(wt, 'merge', '-q', 'main'))
    f.put(wt, { 'docs/up.md': 'final, edited\n' }, 'resolve')
    const at = { repoRoot: f.repo, branch: B, worktree: wt, startBase, landedMain, ownBase: null }
    const r = replayOwnChange(gitPort(f), at)
    assert.deepEqual(r, { kind: 'conflict', base: landedMain, files: ['docs/up2.md'] })
    f.put(wt, { 'docs/up2.md': null }, 'drop it')
    assert.equal(replayOwnChange(gitPort(f), at).kind, 'replayed')
    assert.deepEqual(own(f), ['docs/up.md'])
  })
})
