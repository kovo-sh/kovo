/**
 * An early-started branch whose upstream never landed: however it is dispatched again, the enqueued diff holds no
 * upstream content or the landing guard refuses it with the command that fixes it. Real git repos, the real dispatcher
 * and the real resolve CLI; the landing routes themselves are in unlanded-upstream-guard.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { replayOwnChange } from '../scripts/lib/kovo-dispatch-dag-early-replay.mts'
import { createEarlyStarts } from '../scripts/lib/kovo-dispatch-dag-early-start.mts'
import {
  findUnlandedUpstreams,
  formatUnlandedUpstream,
} from '../scripts/lib/unlanded-upstream-guard.mts'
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
/** What every landing route asks before its gate: the refusal of `branch`, or null when it may land. */
const refusal = (f: Fixture, branch = B): string | null => {
  const at = { repo: f.repo, base: 'main', target: head(f, 'main'), branch, tip: head(f, branch) }
  const v = findUnlandedUpstreams(at)
  assert.ok(v.kind === 'conclusive', JSON.stringify(v))
  return v.value.length ? v.value.map(formatUnlandedUpstream).join('\n') : null
}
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

    assert.match(String(refusal(f)), /upstream=agents\/up@.*early-resolve\.mts --branch/)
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
    assert.notEqual(refusal(f), null, 'the record still decides')
    const done = resolveCli(f, '--resolved', fixed)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(refusal(f), null)
  })

  it('killed between start and finish: a new DAG with a rewritten upstream lands only the own change', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    assert.notEqual(refusal(f), null)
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

  it('a rebased branch is refused until the operator names the copy its own change starts after', async () => {
    const f = fixture()
    const { wt } = await killedMidRun(f, { 'docs/down.md': 'down\n' })
    f.put(f.repo, { 'docs/moved.md': 'main moved\n' }, 'main moved')
    f.git(wt, 'rebase', '-q', 'main')
    assert.notEqual(refusal(f), null)
    assert.equal(resolveCli(f).code, 1)
    const done = resolveCli(f, '--resolved', head(f), '--own-base', `${B}^`)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
  })

  it('an unreadable record refuses; the command asks for a checked head', async () => {
    const f = fixture()
    const { wt } = await killedMidRun(f, { 'docs/down.md': 'down\n' })
    const file = join(f.repo, '.git', REFS, B, 'base')
    const good = f.git(f.repo, 'rev-parse', `${REFS}/${B}/base`)
    for (const broken of ['garbage\n', `${'1'.repeat(40)}\n`, `${f.base}\n`]) {
      writeFileSync(file, broken)
      assert.match(resolveCli(f).err, /record is unreadable .*--resolved \$\(git rev-parse/, broken)
    }
    writeFileSync(file, 'garbage\n')
    f.git(wt, 'rebase', '-q', '--onto', 'main', good)
    f.put(wt, { 'docs/more.md': 'more\n' }, 'more')
    const asked = resolveCli(f)
    assert.equal(asked.code, 1)
    assert.match(asked.err, /--resolved \$\(git rev-parse agents\/down\)/)
    const done = resolveCli(f, '--resolved', head(f))
    assert.equal(done.code, 0, done.err)
    assert.equal(refusal(f), null)
  })

  it('a retry cut from the old head is refused after the record is gone', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    f.git(f.repo, 'branch', `${B}-r2`, B)
    assert.equal(resolveCli(f).code, 0)
    assert.equal(records(f), '')
    assert.equal(refusal(f), null)
    assert.match(
      String(refusal(f, `${B}-r2`)),
      /upstream=agents\/up@.*fix: land agents\/up first, or/,
    )
  })

  it('clean twins: the upstream itself and an unrelated branch pass beside a live record', async () => {
    const f = fixture()
    await killedMidRun(f, { 'docs/down.md': 'down\n' })
    assert.equal(refusal(f, 'agents/up'), null)
    const wt = join(f.root, 'wt/x')
    f.git(f.repo, 'worktree', 'add', '-q', '-b', 'agents/down-x', wt, f.base)
    f.put(wt, { 'docs/x.md': 'x\n' }, 'x')
    assert.equal(refusal(f, 'agents/down-x'), null)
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
    assert.equal(refusal(f), null, 'it holds none of the upstream, which main has')

    const done = resolveCli(f, '--resolved', tip)
    assert.equal(done.code, 0, done.err)
    assert.deepEqual(own(f), ['docs/down.md'])
    assert.equal(f.git(f.repo, 'show', `${B}:docs/up.md`), 'up')
    assert.equal(refusal(f), null)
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
      env: f.env,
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
    const { repo: repoRoot, env } = f
    const at = { repoRoot, branch: B, worktree: wt, startBase, landedMain, ownBase: null, env }
    const r = replayOwnChange(gitPort(f), at)
    const files = ['docs/up2.md']
    assert.deepEqual(r, { kind: 'conflict', base: landedMain, files, unresolved: null })
    f.put(wt, { 'docs/up2.md': null }, 'drop it')
    assert.equal(replayOwnChange(gitPort(f), at).kind, 'replayed')
    assert.deepEqual(own(f), ['docs/up.md'])
  })
})
