/**
 * The R3-05 range review of a commit (`kind: 'commit'`) is the review of a clean worktree at that commit:
 *   - on a pool node it sends the same command, base and commit, while nothing is checked out on this host;
 *   - a run that does not name that commit as the one it read is no verdict;
 *   - on this host the checker gets a worktree at the commit, gone however the run ends.
 * Real temp repo and real git; the pool's transport and the checker's answer are injected.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { after, beforeEach, test } from 'node:test'
import { type ReviewedTree, runKernelCheckOf } from '../scripts/lib/kernel-check-offload.mts'
import { isTrainSpecialPath } from '../scripts/lib/kernel-lane.mts'
import { reviewCandidateRange } from '../scripts/lib/merge-train-kernel-review.mts'
import {
  reviewRangeInChild,
  TRAIN_KERNEL_REVIEW_CLI,
} from '../scripts/lib/merge-train-kernel-review-child.mts'
import { wallClock } from '../scripts/lib/post-job-placement.mts'

const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-review-of-commit-')))
const repo = join(root, 'repo')
const tmp = join(root, 'tmp')
const PARKED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] })
const OPEN = JSON.stringify({ nodes: ['local', 'n1'] })
const saved = { ...process.env }
after(() => {
  process.env = saved
  rmSync(root, { recursive: true, force: true })
})
beforeEach(() => {
  process.env = {
    ...saved,
    KOVO_COMPUTE_POOL: PARKED,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: tmp,
  }
})

const gitIn = (cwd: string, ...args: string[]) => {
  const ident = ['-c', 'user.name=t', '-c', 'user.email=t@t.invalid']
  const r = spawnSync('git', [...ident, ...args], { cwd, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}
const git = (...args: string[]) => gitIn(repo, ...args)
const write = (files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
}
/** A commit of `files` on top of `from`; the repo's own checkout goes back to `main`. */
const commitOn = (from: string, files: Record<string, string>) => {
  git('checkout', '-q', '--detach', from)
  write(files)
  git('add', '-A')
  git('commit', '-q', '-m', Object.keys(files).join())
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return sha
}

const LISTED = 'src/server/kernel/listed.ts'
const ADDED = 'src/server/kernel/added.ts'
mkdirSync(repo, { recursive: true })
mkdirSync(tmp)
git('init', '-q', '-b', 'main')
write({
  'scripts/kernel-manifest.json': JSON.stringify({
    version: 1,
    generator: 'scripts/gen-kernel-manifest.ts',
    files: [LISTED],
  }),
  'scripts/check-kernel-review.ts': '// landed\n',
  'package.json': '{}\n',
  [LISTED]: 'export const a = 1\n',
})
git('add', '-A')
git('commit', '-q', '-m', 'base')
const base = git('rev-parse', 'HEAD')
const kernel = commitOn(base, { [LISTED]: 'export const a = 2\n' })
const plain = commitOn(base, { 'docs/a.md': 'a\n' })
const checker = commitOn(base, { 'scripts/check-kernel-review.ts': '// edited\n' })
const added = commitOn(base, { [ADDED]: 'export const b = 1\n' })
const sideBase = commitOn(base, { 'docs/side.md': 'side\n' })
// What the repo itself has checked out is never read: it edits the checker and is on none of the commits.
write({ 'scripts/check-kernel-review.ts': '// dirty\n', 'scripts/untracked.ts': '\n' })

const worktrees = () => git('worktree', 'list', '--porcelain').match(/^worktree /gm)!.length
function assertNoneLeft() {
  assert.deepEqual(readdirSync(tmp), [])
  assert.equal(worktrees(), 1)
}

interface Sent {
  readonly cmd: string
  readonly baseRef: string
  readonly extraRefs: readonly string[]
  readonly worktrees: number
}
/** A pool whose node names the commit it ran at (`ranAt`) and whose checker passes, covering what it was asked about. */
function pool(ranAt: (baseRef: string) => unknown = ref => ref) {
  const sent: Sent[] = []
  const scheduler = (args: readonly string[]) => {
    const all = (flag: string) => args.flatMap((a, i) => (a === flag ? [args[i + 1]!] : []))
    if (args[0] === 'pick')
      return { status: 0, stdout: '{"action":"place","node":"n1","host":"n1"}', stderr: '' }
    if (args[0] !== 'remote-exec') return { status: 0, stdout: '{}', stderr: '' }
    const [cmd = ''] = all('--cmd')
    const [baseRef = ''] = all('--base-ref')
    sent.push({ cmd, baseRef, extraRefs: all('--extra-ref'), worktrees: worktrees() })
    const kernelFilesTouched = [LISTED, ...(cmd.includes('--widen') ? [ADDED] : [])]
    const verdict = JSON.stringify({ ok: true, kernelFilesTouched, violations: [] })
    return {
      status: 0,
      stdout: `${JSON.stringify({ ok: true, baseSha: ranAt(baseRef) })}\n`,
      stderr: `KOVO_REMOTE_STDOUT_B64 ${Buffer.from(verdict).toString('base64')}\n`,
    }
  }
  return { sent, scheduler }
}
const PASS = { kind: 'pass', ok: true, note: '' }

/** The review of `from..commit`, asked about a clean worktree at `commit` and about the commit: what each sent. */
function bothForms(from: string, commit: string) {
  const wt = join(root, 'candidate')
  const ask = (tree: ReviewedTree) => {
    const p = pool()
    const verdict = reviewCandidateRange({
      ...{ ...tree, base: from, isSpecial: isTrainSpecialPath },
      scheduler: p.scheduler,
    })
    assert.deepEqual(verdict, PASS)
    return p.sent
  }
  git('worktree', 'add', '-q', '--detach', wt, commit)
  let clean: Sent[]
  try {
    clean = ask({ kind: 'worktree', worktree: wt })
  } finally {
    git('worktree', 'remove', '--force', wt)
  }
  const ofCommit = ask({ kind: 'commit', repo, commit })
  const wire = (s: Sent) => ({ cmd: s.cmd, baseRef: s.baseRef, extraRefs: s.extraRefs })
  assert.deepEqual(ofCommit.map(wire), clean.map(wire))
  for (const s of ofCommit) {
    assert.equal(s.baseRef, commit, 'the node runs at the exact commit')
    assert.equal(s.worktrees, 1, 'nothing is checked out here')
    assert.ok(s.cmd.includes(from), 'against the exact base')
  }
  assertNoneLeft()
  return ofCommit
}

test('a range with kernel files sends what a clean worktree sends', () => {
  const sent = bothForms(base, kernel)
  assert.equal(sent.length, 1)
  assert.deepEqual(sent[0]!.extraRefs, [])
  assert.doesNotMatch(sent[0]!.cmd, /KOVO_TRUSTED_BASE/, 'the unchanged checker runs as it is')
})

test('a range without kernel files is run as well', () => {
  assert.equal(bothForms(base, plain).length, 1)
})

test('a range that changes scripts/ is judged by the checker of the base', () => {
  const [run] = bothForms(base, checker)
  assert.match(run!.cmd, /KOVO_TRUSTED_BASE/)
})

test('a new file under src/server/kernel/ is reviewed with a widened manifest', () => {
  const sent = bothForms(base, added)
  assert.equal(sent.length, 2)
  assert.doesNotMatch(sent[0]!.cmd, /--widen/)
  assert.ok(sent[1]!.cmd.includes('--widen') && sent[1]!.cmd.includes(ADDED))
})

test('a base outside the ancestry is shipped beside the commit', () => {
  const [run] = bothForms(sideBase, kernel)
  assert.deepEqual(run!.extraRefs, [sideBase])
})

test('a run that does not name the reviewed commit is no verdict', () => {
  for (const ranAt of [() => base, () => undefined]) {
    const p = pool(ranAt)
    const v = reviewCandidateRange({
      ...{ kind: 'commit', repo, commit: kernel, base, isSpecial: isTrainSpecialPath },
      scheduler: p.scheduler,
    })
    assert.equal(p.sent.length, 1)
    assert.equal(v.kind, 'infra_fault')
    assert.match(v.note, new RegExp(`not at ${kernel}`))
  }
})

test('a name that is no full commit sha is never run', () => {
  git('branch', 'movable', kernel)
  for (const commit of ['movable', kernel.slice(0, 12), git('rev-parse', `${kernel}^{tree}`)]) {
    const p = pool()
    const v = reviewCandidateRange({
      ...{ kind: 'commit', repo, commit, base, isSpecial: isTrainSpecialPath },
      scheduler: p.scheduler,
    })
    assert.equal(v.kind, 'infra_fault')
    assert.match(v.note, /not_a_commit_sha/)
    assert.deepEqual(p.sent, [])
  }
})

test('a run on this host reads a worktree at the commit, and none is left', () => {
  const seen: { head: string; root: string; cwd: string }[] = []
  const run = (body: () => number, pinLocal: string | null, registry: string) =>
    runKernelCheckOf(
      { kind: 'commit', repo, commit: kernel },
      {
        label: 'kernel-check',
        local: [process.execPath, 'x.mts', '--root', kernel, '--base', base],
        remote: ['scripts/x.mts', '--root', kernel, '--base', base],
        checker: 'trusted-host',
        pinLocal,
        stateFile: null,
        timeoutMs: 60_000,
        clock: wallClock,
        env: { ...process.env, KOVO_COMPUTE_POOL: registry },
        runLocal: (argv, cwd) => {
          const at = argv[argv.indexOf('--root') + 1]!
          seen.push({ head: gitIn(at, 'rev-parse', 'HEAD'), root: at, cwd })
          assert.equal(gitIn(at, 'status', '--porcelain'), '')
          return { status: body(), stdout: 'out', stderr: '' }
        },
        scheduler: () => assert.fail('no pool pick'),
        say: () => {},
      },
    )
  for (const [pin, registry] of [
    [null, OPEN],
    ['custom_checker_script', PARKED],
  ] as const) {
    const r = run(() => 1, pin, registry)
    assert.ok(r.where === 'local', JSON.stringify(r))
    assert.equal(r.result.status, 1)
    assertNoneLeft()
    const threw = run(() => assert.fail('checker broke'), pin, registry)
    assert.ok(threw.where === 'unplaced', 'a thrown run is no verdict')
    assert.match(threw.reason, /checker broke/)
    assertNoneLeft()
  }
  assert.equal(seen.length, 4)
  for (const s of seen) {
    assert.equal(s.head, kernel)
    assert.equal(s.root, s.cwd)
    assert.equal(dirname(s.root), tmp)
  }
})

test('a stopped run on this host leaves no worktree', async () => {
  process.env.KOVO_COMPUTE_POOL = OPEN
  const started = join(root, 'started')
  const checkerScript = join(root, 'hang.mjs')
  writeFileSync(
    checkerScript,
    `import { writeFileSync } from 'node:fs'\n` +
      `writeFileSync(${JSON.stringify(started)}, process.argv[process.argv.indexOf('--root') + 1])\n` +
      `Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 60_000)\n`,
  )
  const lib = new URL('../scripts/lib/merge-train-kernel-review.mts', import.meta.url).href
  const cli = join(root, 'cli.mjs')
  const opts = { kind: 'commit', repo, commit: kernel, base, script: checkerScript }
  writeFileSync(
    cli,
    `import { reviewCandidateRange } from ${JSON.stringify(lib)}\n` +
      `reviewCandidateRange({ ...${JSON.stringify(opts)}, isSpecial: () => false })\n`,
  )
  const stop = new AbortController()
  const range = { kind: 'commit', repo, commit: kernel, base, alsoKernel: [] } as const
  const answer = reviewRangeInChild({ ...range, cli, stop: stop.signal })
  const rejected = assert.rejects(answer, /stopped by the test/)
  const wrote = () => existsSync(started) && readFileSync(started, 'utf8') !== ''
  for (let i = 0; i < 400 && !wrote(); i++) await delay(25)
  const wt = readFileSync(started, 'utf8')
  assert.equal(gitIn(wt, 'rev-parse', 'HEAD'), kernel)
  stop.abort(new Error('stopped by the test'))
  await rejected
  assertNoneLeft()
})

test('the real range CLI takes a commit, or a worktree, and never both', () => {
  process.env.KOVO_COMPUTE_POOL = OPEN
  const cli = (...args: string[]) => {
    const argv = [TRAIN_KERNEL_REVIEW_CLI, ...args, '--base', base, '--json']
    return spawnSync(process.execPath, argv, { encoding: 'utf8', cwd: root })
  }
  const ok = cli('--repo', repo, '--commit', plain)
  assert.equal(ok.status, 0, ok.stderr)
  assert.deepEqual(JSON.parse(ok.stdout), PASS)
  const refused = cli('--repo', repo, '--commit', kernel)
  assert.equal(refused.status, 1, refused.stderr)
  assert.equal((JSON.parse(refused.stdout) as { kind: string }).kind, 'violation')
  assertNoneLeft()
  for (const args of [
    ['--root', repo, '--repo', repo, '--commit', plain],
    ['--repo', repo],
    ['--commit', plain],
  ])
    assert.equal(cli(...args).status, 2, args.join(' '))
})
