/**
 * Typed no-commits outcome (scripts/lib/no-commits-outcome.mts): an exit-0 implement job whose branch carries no own
 * content settles `already-on-main` (exit 0, DAG dependents unlock) ONLY on host-verified git facts, and every other
 * stop surfaces a typed reason with exit 1. Real git repos; the job-done case spawns the real
 * `kovo-dispatch.mjs job-done` hook end to end.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  ALREADY_ON_MAIN_DETAIL,
  alreadyOnMainLine,
  classifyNoCommits,
  noCommitsResult,
  type NoCommitsDeps,
  type NoCommitsJob,
} from '../scripts/lib/no-commits-outcome.mts'
import { isEmptyImplementBranch } from '../scripts/lib/empty-implement-branch.mts'
import { nodeReadiness } from '../scripts/lib/kovo-dispatch-dag-order.mts'
import { formatPreExitChecklist } from '../scripts/lib/dispatch-preflight.mts'
import type { JobDoneHeavyCall } from '../scripts/lib/job-done-offload.mts'
import type { RunResult } from '../scripts/lib/post-job-remote-offload.mts'
import {
  classifyAside,
  COMPILE_CACHE_ENV,
  fileInLease,
  OPEN_REGISTRY,
  seedBaseRepo,
} from './helpers/no-commits-fixture.ts'
import { checkerClosure, seedGraderTree } from './helpers/pinned-grader-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-no-commits-')))
  roots.push(d)
  return d
}
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.test',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.test',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const sh = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  }).trim()
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...GIT_ENV },
  })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim() }
}
function write(repo: string, rel: string, body: string): void {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), body)
}
function commit(repo: string, rel: string, body: string, msg: string): string {
  write(repo, rel, body)
  sh(repo, 'add', '-A')
  sh(repo, 'commit', '-q', '-m', msg)
  return sh(repo, 'rev-parse', 'HEAD')
}

/** main at `base` (README + src/a.ts) and `agents/feat` branched there; returns the paths + base sha. */
function fixture() {
  const root = scratch()
  const repo = join(root, 'repo')
  const base = seedBaseRepo(repo)
  return { root, repo, base, tmp: join(root, 'kovo-tmp') }
}
function brief(root: string, manifest: object | null): string {
  const p = join(root, `brief-${Math.random().toString(16).slice(2)}.md`)
  const block = manifest
    ? `\n## Deliverable Check\n\n\`\`\`json\n${JSON.stringify(manifest)}\n\`\`\`\n`
    : ''
  writeFileSync(p, `# Stream: feat\n\nDo the thing.\n${block}`)
  return p
}
const job = (base: string, promptFile: string | null): NoCommitsJob => ({
  branch: 'agents/feat',
  baseSha: base,
  promptFile,
  lease: ['src/**'],
  alreadyFixedAfterSha: null,
})
const deps = (f: ReturnType<typeof fixture>) => ({
  repoRoot: f.repo,
  git,
  env: { ...COMPILE_CACHE_ENV, KOVO_TMPDIR: f.tmp, KOVO_COMPUTE_POOL: OPEN_REGISTRY },
  inLease: fileInLease,
  say: () => {},
  runHeavy: (): RunResult => {
    throw new Error('pool off: nothing is offloaded')
  },
})

describe('no-commits outcome', () => {
  it('(a) a merge repair resolving to main settles already_on_main and unlocks the downstream DAG node', async () => {
    const f = fixture()
    sh(f.repo, 'checkout', '-q', 'agents/feat')
    commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'feat: b')
    sh(f.repo, 'checkout', '-q', 'main')
    commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'feat: b (landed by a sibling stream)')
    sh(f.repo, 'checkout', '-q', 'agents/feat')
    sh(f.repo, 'merge', '-q', '--no-edit', 'main')
    sh(f.repo, 'checkout', '-q', 'main')
    const j = job(
      f.base,
      brief(f.root, { must_exist: [{ kind: 'file', path: 'src/b.ts' }], must_not_exist: [] }),
    )
    assert.equal(isEmptyImplementBranch(j, f.repo, git).kind, 'empty')
    const out = await classifyNoCommits(j, null, deps(f))
    assert.equal(out.kind, 'already_on_main')
    assert.equal(out.kind === 'already_on_main' && out.verifiedBy, 'merge_resolved_to_main')
    const r = noCommitsResult(out)
    assert.deepEqual(r, { exit: 0, detail: ALREADY_ON_MAIN_DETAIL })
    const results = new Map([['up', { status: r.exit === 0 ? 'ok' : 'failed' }]])
    assert.deepEqual(nodeReadiness({ dependsOn: ['up'] }, results), { kind: 'ready' })

    // The same merge repair whose declared deliverable is absent on that tree fails closed.
    const missing = brief(f.root, {
      must_exist: [{ kind: 'file', path: 'src/nope.ts' }],
      must_not_exist: [],
    })
    const bad = await classifyNoCommits(job(f.base, missing), null, deps(f))
    assert.equal(bad.kind, 'empty_unexpected')
    assert.equal(noCommitsResult(bad).exit, 1)
  })

  it('(a) a merge-in with no own commits is not a merge repair: empty_unexpected', async () => {
    const f = fixture()
    commit(f.repo, 'src/c.ts', 'export const c = 3\n', 'main moves')
    sh(f.repo, 'checkout', '-q', 'agents/feat')
    sh(f.repo, 'merge', '-q', '--no-edit', '--no-ff', 'main')
    sh(f.repo, 'checkout', '-q', 'main')
    const out = await classifyNoCommits(job(f.base, brief(f.root, null)), null, deps(f))
    assert.equal(out.kind, 'empty_unexpected')
    const r = noCommitsResult(out)
    assert.equal(r.exit, 1)
    assert.match(r.detail, /^empty-unexpected: no-own-commits/)
    const results = new Map([['up', { status: 'failed' }]])
    assert.deepEqual(nodeReadiness({ dependsOn: ['up'] }, results), {
      kind: 'skip',
      upstream: 'up',
    })
  })

  it('(b) ALREADY_ON_MAIN passes only on a main commit after base whose deliverable manifest holds', async () => {
    const f = fixture()
    const base = f.base
    const landed = commit(f.repo, 'src/d.ts', 'export const d = 4\n', 'feat: d landed by a sibling')
    const pass = brief(f.root, {
      must_exist: [{ kind: 'export', file: 'src/d.ts', name: 'd' }],
      must_not_exist: [],
    })
    const text = `Work is already on main.\n\n\`ALREADY_ON_MAIN: ${landed.slice(0, 12)}\``
    const ok = await classifyNoCommits(job(base, pass), text, deps(f))
    assert.deepEqual(ok, {
      kind: 'already_on_main',
      verifiedBy: 'cited_ancestor_and_deliverable',
      citedSha: landed,
    })

    // Failing deliverable check: fail closed.
    const fail = brief(f.root, {
      must_exist: [{ kind: 'export', file: 'src/d.ts', name: 'e' }],
      must_not_exist: [],
    })
    const failed = await classifyNoCommits(job(base, fail), text, deps(f))
    assert.equal(failed.kind, 'empty_unexpected')
    assert.match(noCommitsResult(failed).detail, /DELIVERABLE_MISSING/)

    // A real commit that is NOT on main (a side branch): fail closed.
    sh(f.repo, 'checkout', '-q', '-b', 'side')
    const side = commit(f.repo, 'src/x.ts', 'export const x = 0\n', 'side')
    sh(f.repo, 'checkout', '-q', 'main')
    const notAncestor = await classifyNoCommits(
      job(base, pass),
      `ALREADY_ON_MAIN: ${side}`,
      deps(f),
    )
    assert.equal(notAncestor.kind, 'empty_unexpected')
    assert.match(noCommitsResult(notAncestor).detail, /not an ancestor of main/)

    // Bogus sha, ambiguous claims, unreadable brief: all fail closed with exit 1.
    for (const [t, pf] of [
      ['ALREADY_ON_MAIN: deadbeefdeadbeef', pass],
      ['ALREADY_ON_MAIN: HEAD', pass],
      [`ALREADY_ON_MAIN: ${landed}\nALREADY_ON_MAIN: ${side}`, pass],
      [`ALREADY_ON_MAIN: ${landed}`, join(f.root, 'missing-brief.md')],
      [`ALREADY_ON_MAIN: ${landed}`, null],
    ] as const) {
      const out = await classifyNoCommits(job(base, pf), t, deps(f))
      assert.equal(out.kind, 'empty_unexpected', t)
      assert.equal(noCommitsResult(out).exit, 1)
    }
  })

  /** main: init -> `failed` (the red run's head) -> `fix` (adds src/fix.ts) -> `base` (the heal's dispatch base). */
  function healFixture() {
    const f = fixture()
    const failed = commit(f.repo, 'src/a.ts', 'export const a = 0\n', 'break a')
    const fix = commit(f.repo, 'src/fix.ts', 'export const fix = 1\n', 'fix a')
    const base = commit(f.repo, 'src/later.ts', 'export const later = 1\n', 'unrelated')
    sh(f.repo, 'branch', '-f', 'agents/feat', base)
    const promptFile = brief(f.root, {
      must_exist: [{ kind: 'file', path: 'src/fix.ts' }],
      must_not_exist: [],
    })
    const heal: NoCommitsJob = { ...job(base, promptFile), alreadyFixedAfterSha: failed }
    return { ...f, init: f.base, failed, fix, base, heal }
  }

  it('(d) a CI heal settles on a fix after the failed head that its base already holds; other jobs never do', async () => {
    const f = healFixture()
    const claim = `ALREADY_ON_MAIN: ${f.fix}`
    const settled = {
      kind: 'already_on_main',
      verifiedBy: 'cited_ancestor_and_deliverable',
      citedSha: f.fix,
    }
    assert.deepEqual(await classifyNoCommits(f.heal, claim, deps(f)), settled)
    // The real heal dispatch has no lease: the check fails before the fix and passes on main.
    assert.deepEqual(await classifyNoCommits({ ...f.heal, lease: null }, claim, deps(f)), settled)

    const normal = await classifyNoCommits(
      { ...f.heal, alreadyFixedAfterSha: null },
      claim,
      deps(f),
    )
    assert.equal(normal.kind, 'empty_unexpected')
    assert.match(noCommitsResult(normal).detail, /not a commit made after base/)
  })

  it('(d) a CI heal citing the failed head, its history, or with an unusable failed head fails closed', async () => {
    const f = healFixture()
    for (const sha of [f.failed, f.init]) {
      const out = await classifyNoCommits(f.heal, `ALREADY_ON_MAIN: ${sha}`, deps(f))
      assert.equal(out.kind, 'empty_unexpected')
      assert.match(noCommitsResult(out).detail, /not a commit made after failed head/)
    }
    const claim = `ALREADY_ON_MAIN: ${f.fix}`
    for (const bad of ['deadbeef'.repeat(5), 'no-such-ref', '']) {
      const out = await classifyNoCommits({ ...f.heal, alreadyFixedAfterSha: bad }, claim, deps(f))
      assert.equal(out.kind, 'empty_unexpected', bad)
      assert.match(noCommitsResult(out).detail, /failed run head .*unresolvable/)
    }
    sh(f.repo, 'checkout', '-q', '-b', 'side', f.init)
    const offMain = commit(f.repo, 'src/s.ts', 'export const s = 1\n', 'never on main')
    sh(f.repo, 'checkout', '-q', 'main')
    const off = await classifyNoCommits(
      { ...f.heal, alreadyFixedAfterSha: offMain },
      claim,
      deps(f),
    )
    assert.match(noCommitsResult(off).detail, /failed run head .* is not an ancestor of main/)
    const uncited = await classifyNoCommits(f.heal, `ALREADY_ON_MAIN: ${offMain}`, deps(f))
    assert.match(noCommitsResult(uncited).detail, /not an ancestor of main/)
  })

  /**
   * A lease-less CI heal whose check is a real exit command, on a history of base (with the real checker) -> failed head
   * -> `fix` (adds src/fix.mjs). `mode` is how src/check.mjs ends while src/fix.mjs is absent.
   */
  function healExitCommand(mode: string, seedChecker: (repo: string) => void = () => {}) {
    const f = fixture()
    write(f.repo, '.gitignore', '/node_modules/\n')
    seedChecker(f.repo)
    const check = `import { existsSync } from 'node:fs'
const mode = existsSync('src/fix.mjs') ? '0' : ${JSON.stringify(mode)}
if (mode === 'kill') process.kill(process.pid, 'SIGKILL')
else if (mode === 'hang') setInterval(() => {}, 1000)
else process.exitCode = Number(mode)
`
    const failed = commit(f.repo, 'src/check.mjs', check, 'failed head')
    const fix = commit(f.repo, 'src/fix.mjs', 'export const ok = true\n', 'cited')
    const healJob = (cmd: string[]): NoCommitsJob => {
      const promptFile = brief(f.root, { exit_commands: [{ id: 'tests', cmd }] })
      return {
        ...job(sh(f.repo, 'rev-parse', 'main'), promptFile),
        lease: null,
        alreadyFixedAfterSha: failed,
      }
    }
    const d = deps(f)
    const claim = (
      cmd: string[],
      over: Partial<NoCommitsDeps>,
      env: Record<string, string | undefined>,
    ) =>
      classifyNoCommits(healJob(cmd), `ALREADY_ON_MAIN: ${fix}`, {
        ...d,
        ...over,
        env: { ...process.env, ...d.env, ...env },
      })
    /** The same claim in its own process, so claims on separate fixtures overlap. */
    const aside = (
      t: TestContext,
      cmd: string[],
      env: Record<string, string | undefined> = {},
      sha = fix,
    ) =>
      classifyAside(t, {
        root: f.root,
        job: healJob(cmd),
        text: `ALREADY_ON_MAIN: ${sha}`,
        env: { ...process.env, ...d.env, ...env },
      })
    return { ...f, failed, fix, claim, aside }
  }
  const CHECK = [process.execPath, 'src/check.mjs']

  it('(e) a killed, timed-out or unspawnable parent run is no proof the test was red', async t => {
    const twin = async () =>
      assert.equal((await healExitCommand('1').aside(t, CHECK)).kind, 'already_on_main', 'TP twin')
    const faulted = (
      [
        ['kill', /killed by SIGKILL/, {}],
        ['hang', /timed out after/, { KOVO_DELIVERABLE_TIMEOUT_MS: '700' }],
      ] as const
    ).map(async ([mode, why, env]) => {
      const out = await healExitCommand(mode).aside(t, CHECK, env)
      assert.equal(out.kind, 'empty_unexpected', mode)
      assert.match(noCommitsResult(out).detail, why)
    })
    const unspawnable = async () => {
      const f = healExitCommand('1')
      writeFileSync(join(f.repo, 'tool'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
      sh(f.repo, 'add', '-A')
      sh(f.repo, 'commit', '-q', '-m', 'adds the tool')
      const out = await f.aside(t, ['./tool'], {}, sh(f.repo, 'rev-parse', 'HEAD'))
      assert.equal(out.kind, 'empty_unexpected')
      assert.match(noCommitsResult(out).detail, /spawn failed/)
    }
    await Promise.all([twin(), ...faulted, unspawnable()])
  })

  it('(e) a side-branch commit whose parent never held the failed head (no test file there) is no proof', async () => {
    const f = fixture()
    sh(f.repo, 'checkout', '-q', '-b', 'side')
    const side = commit(f.repo, 'src/x.mjs', 'export const x = 1\n', 'stream commit')
    sh(f.repo, 'checkout', '-q', 'main')
    const failed = commit(f.repo, 'src/check.mjs', 'process.exit(0)\n', 'adds the flaky test')
    sh(f.repo, 'merge', '-q', '--no-ff', '--no-edit', 'side')
    const promptFile = brief(f.root, { exit_commands: [{ id: 'tests', cmd: CHECK }] })
    const out = await classifyNoCommits(
      { ...job(failed, promptFile), lease: null, alreadyFixedAfterSha: failed },
      `ALREADY_ON_MAIN: ${side}`,
      deps(f),
    )
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /first parent .* does not contain failed head/)
  })

  describe('(f) on a host that parks `local`, exit_commands run on a pool worker', () => {
    const seedChecker = (repo: string) => seedGraderTree(repo, checkerClosure())
    /** The registry env of a parked host, and a `runHeavy` that records each call and answers with `place`. */
    function parked(root: string, place: (s: JobDoneHeavyCall, n: number) => RunResult) {
      const state = join(root, 'state')
      mkdirSync(state)
      const nodes = [{ name: 'local', disabled: true }, 'kovo-test-nohost-1']
      writeFileSync(join(state, 'compute-pool.json'), JSON.stringify({ nodes }))
      const calls: { kind: string; head: string }[] = []
      const runHeavy = (s: JobDoneHeavyCall): RunResult => {
        calls.push({ kind: s.kind, head: sh(s.cwd, 'rev-parse', 'HEAD') })
        return place(s, calls.length)
      }
      const env = { KOVO_POOL_OFF: undefined, KOVO_COMPUTE_POOL: undefined, KOVO_STATE_DIR: state }
      return { calls, runHeavy, env }
    }
    const onNode = (s: JobDoneHeavyCall) => s.runLocal(s.argv, s.cwd)
    const unplaced: RunResult = { status: null, stdout: '', stderr: 'deliverable-exit-cmd not run' }

    it('tip and parent both go through runHeavy, and an observed red then green settles', async () => {
      const f = healExitCommand('1', seedChecker)
      const p = parked(f.root, onNode)
      const out = await f.claim(CHECK, { runHeavy: p.runHeavy }, p.env)
      assert.equal(out.kind, 'already_on_main', JSON.stringify(out))
      assert.deepEqual(p.calls, [
        { kind: 'deliverableExitCmd', head: f.fix },
        { kind: 'deliverableExitCmd', head: f.failed },
      ])
    })

    it('an unplaced tip run is not green; an unplaced, transport-failed or killed parent run is not red', async () => {
      const f = healExitCommand('1', seedChecker)
      const tip = parked(f.root, () => unplaced)
      const notGreen = await f.claim(CHECK, { runHeavy: tip.runHeavy }, tip.env)
      assert.equal(notGreen.kind, 'empty_unexpected')
      assert.match(noCommitsResult(notGreen).detail, /exit=none deliverable-exit-cmd not run/)
      assert.equal(tip.calls.length, 1)

      const ruledRed = 'DELIVERABLE_EXIT_COMMAND_FAILED tests: exit 1 (want 0)'
      for (const parentRun of [
        unplaced,
        { ...unplaced, stderr: ruledRed },
        { status: 1, stdout: '', stderr: 'ssh: connection reset' },
        { status: 75, stdout: '', stderr: ruledRed },
      ]) {
        const g = healExitCommand('1', seedChecker)
        const p = parked(g.root, (s, n) => (n === 1 ? onNode(s) : parentRun))
        const out = await g.claim(CHECK, { runHeavy: p.runHeavy }, p.env)
        assert.equal(out.kind, 'empty_unexpected', JSON.stringify(parentRun))
        assert.equal(p.calls.length, 2)
      }

      const k = healExitCommand('kill', seedChecker)
      const p = parked(k.root, onNode)
      const killed = await k.claim(CHECK, { runHeavy: p.runHeavy }, p.env)
      assert.equal(killed.kind, 'empty_unexpected')
      assert.match(noCommitsResult(killed).detail, /EXIT_COMMAND_NOT_RULED killed by SIGKILL/)
    })

    it('a parent whose own checker cannot mark a killed test is no proof of red', async () => {
      const f = healExitCommand('kill', repo => {
        seedChecker(repo)
        const rel = 'scripts/lib/cutover-manifest-check.mts'
        const old = readFileSync(join(repo, rel), 'utf8')
        write(repo, rel, old.replaceAll('EXIT_COMMAND_NOT_RULED', 'OLD_CHECKER'))
      })
      const p = parked(f.root, onNode)
      const out = await f.claim(CHECK, { runHeavy: p.runHeavy }, p.env)
      assert.equal(out.kind, 'empty_unexpected')
      assert.match(noCommitsResult(out).detail, /checker predates EXIT_COMMAND_NOT_RULED/)
    })
  })

  it('(c) blocked_lease / blocked_missing_prereq / non_repro surface typed reasons, exit 1', async () => {
    const f = fixture()
    const d = deps(f)
    const j = job(f.base, brief(f.root, null))
    const lease = await classifyNoCommits(j, 'Need more files.\nLEASE_WIDEN: src/x.ts, src/y.ts', d)
    assert.deepEqual(lease, { kind: 'blocked_lease', requestedPaths: ['src/x.ts', 'src/y.ts'] })
    assert.deepEqual(noCommitsResult(lease), {
      exit: 1,
      detail: 'blocked-lease: src/x.ts,src/y.ts',
    })
    const prereq = await classifyNoCommits(
      j,
      '- `BLOCKED_MISSING_PREREQ: scripts/lib/new-port.mts`',
      d,
    )
    assert.deepEqual(prereq, {
      kind: 'blocked_missing_prereq',
      missing: ['scripts/lib/new-port.mts'],
    })
    assert.deepEqual(noCommitsResult(prereq), {
      exit: 1,
      detail: 'blocked-missing-prereq: scripts/lib/new-port.mts',
    })
    const nr = await classifyNoCommits(j, 'NON_REPRO: clean twin already rejects the probe', d)
    assert.equal(
      noCommitsResult(nr).detail,
      'non-repro-fp-guard: clean twin already rejects the probe',
    )
    const none = await classifyNoCommits(j, 'All done!', d)
    assert.equal(none.kind, 'empty_unexpected')
    assert.match(noCommitsResult(none).detail, /^empty-unexpected: /)
  })

  it('every implement worker preamble documents the stop markers', () => {
    const text = formatPreExitChecklist()
    for (const m of ['ALREADY_ON_MAIN:', 'BLOCKED_MISSING_PREREQ:', 'LEASE_WIDEN:', 'NON_REPRO:'])
      assert.ok(text.includes(m), m)
  })

  it('real job-done hook: verified ALREADY_ON_MAIN settles exit 0, a bogus one fails closed', async t => {
    const seed = fixture()
    const landed = commit(
      seed.repo,
      'src/d.ts',
      'export const d = 4\n',
      'feat: d landed by a sibling',
    )
    // Each hook run owns a copy of the repo, its state, results, ctx and log, so the runs overlap.
    const run = async (resultText: string, heal: object = {}) => {
      const root = scratch()
      const f = { ...seed, root, repo: join(root, 'repo'), tmp: join(root, 'kovo-tmp') }
      cpSync(seed.repo, f.repo, { recursive: true })
      const state = join(f.root, 'state')
      const resultsDir = join(f.root, 'results')
      mkdirSync(state, { recursive: true })
      mkdirSync(resultsDir, { recursive: true })
      const ctxJob = {
        stream: 'feat',
        mode: 'implement',
        branch: 'agents/feat',
        baseSha: f.base,
        lease: ['src/d.ts'],
        localWorktree: null,
        promptFile: brief(f.root, {
          must_exist: [{ kind: 'file', path: 'src/d.ts' }],
          must_not_exist: [],
        }),
        out: null,
        autoMerge: false,
        deferMerge: false,
        ...heal,
      }
      const ctxFile = join(f.root, 'ctx.json')
      writeFileSync(
        ctxFile,
        JSON.stringify({ repoRoot: f.repo, resultsDir, jobs: { feat: ctxJob } }),
      )
      const log = join(f.root, 'job.log')
      writeFileSync(
        log,
        `[kovo-dispatch] RESULT b64=${Buffer.from(resultText).toString('base64')}\n` +
          '[kovo-dispatch] DONE status=clean exit=0 stream=feat\n',
      )
      const r = await spawnAsync(
        t,
        process.execPath,
        [join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'), 'job-done', '--ctx', ctxFile],
        {
          cwd: f.repo,
          timeout: 30_000,
          env: {
            HOME: process.env.HOME,
            PATH: process.env.PATH,
            ...GIT_ENV,
            ...COMPILE_CACHE_ENV,
            KOVO_STATE_DIR: state,
            KOVO_TMPDIR: f.tmp,
            JOB_NAME: 'feat',
            JOB_LOG: log,
            JOB_EXIT: '0',
            JOB_NODE: 'local',
          },
        },
      )
      assert.equal(r.status, 0, r.stderr)
      return {
        stderr: r.stderr,
        result: JSON.parse(readFileSync(join(resultsDir, 'feat.json'), 'utf8')),
      }
    }
    // The CI heal ctx (no lease; the base already holds the fix): the failed head anchors the same claim.
    const heal = { baseSha: landed, lease: null }
    const claim = `ALREADY_ON_MAIN: ${landed}`
    const [ok, bad, unanchored, healed] = await Promise.all([
      run(claim),
      run('ALREADY_ON_MAIN: 0123456789abcdef'),
      run(claim, heal),
      run(claim, { ...heal, alreadyFixedAfterSha: seed.base }),
    ])
    assert.equal(ok.result.exit, 0)
    assert.equal(ok.result.detail, ALREADY_ON_MAIN_DETAIL)
    assert.match(
      ok.stderr,
      /NO_COMMITS_OUTCOME job=feat kind=already_on_main exit=0 verified_by=cited_ancestor/,
    )
    assert.equal(bad.result.exit, 1)
    assert.match(bad.result.detail, /^empty-unexpected: already-on-main claim: unknown commit/)

    assert.equal(unanchored.result.exit, 1)
    assert.deepEqual([healed.result.exit, healed.result.detail], [0, ALREADY_ON_MAIN_DETAIL])
    assert.match(alreadyOnMainLine(healed.stderr, 'feat') ?? '', new RegExp(`cited=${landed}`))
    assert.equal(alreadyOnMainLine(healed.stderr, 'other'), null)
    assert.equal(alreadyOnMainLine(bad.stderr, 'feat'), null)
  })
})
