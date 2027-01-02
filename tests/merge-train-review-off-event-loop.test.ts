/**
 * The merge-train consumer keeps answering its gates while an R3-05 review or a tip composition waits: both run in an
 * awaited child process. Real processes and real git; the stub range CLIs stand in for the checker's wait only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { test, type TestContext } from 'node:test'
import type { ReviewedTree } from '../scripts/lib/kernel-check-offload.mts'
import { createMemberReviews } from '../scripts/lib/merge-batch-member-reviews.mts'
import { createTipChecks } from '../scripts/lib/merge-batch-spec-checks.mts'
import { buildTipInChild } from '../scripts/lib/merge-train-compose-child.mts'
import type { TrainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'
import {
  reviewRangeInChild,
  TRAIN_KERNEL_REVIEW_CLI,
} from '../scripts/lib/merge-train-kernel-review-child.mts'
import { ProcessGroupSet } from '../scripts/lib/process-group-reaper.mts'
import { gitFaultRepo } from './helpers/git-fault-shim.ts'

const lib = (name: string) => new URL(`../scripts/lib/${name}`, import.meta.url).href
const mb = (await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)) as {
  defaultKernelReview: (
    o: ReviewedTree & { base: string; alsoKernel: readonly string[] },
    cli?: string,
  ) => Promise<TrainKernelReview>
  runMergeBatch: (
    o: object,
    deps: object,
  ) => Promise<{ results: { branch: string; status: string; sha: string; note: string }[] }>
}

const PASS = { kind: 'pass', ok: true, note: '' }
const VIOLATION = { kind: 'violation', ok: false, note: 'needs an independent review' }
const UNPLACED = {
  ...{ kind: 'infra_fault', ok: false, fault: 'unplaced' },
  note: 'not offloaded (pick: pool_saturated)',
}
const FAULT = { ...UNPLACED, fault: 'no_verdict' }
const print = (v: object) => `console.log(${JSON.stringify(JSON.stringify(v))})\n`
/** Blocks the child's own thread, as the capacity wait does. */
const block = (ms: number) =>
  `Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ${ms})\n`

function tempDir(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-review-child-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
function stubCli(t: TestContext, body: string) {
  const cli = join(tempDir(t), 'cli.mjs')
  writeFileSync(cli, body)
  return cli
}
const review = (cli: string) =>
  reviewRangeInChild({
    ...{ kind: 'worktree', worktree: '/wt', base: 'base', alsoKernel: [] },
    ...{ cli, stop: null },
  })

function captureStderr(t: TestContext) {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((s: string) => (lines.push(String(s)), true)) as typeof write
  t.after(() => {
    process.stderr.write = write
  })
  return lines
}

const alive = (pid: number) => {
  // A zombie awaiting its reaper is dead: signal 0 alone would call it alive. ps exits 1 when there is no such process.
  const ps = spawnSync('ps', ['-o', 'stat=', '-p', String(pid)], { encoding: 'utf8' })
  const stat = ps.stdout?.trim()
  assert.ok(stat ? ps.status === 0 : ps.status === 1 && !ps.stderr, `ps: ${ps.error ?? ps.stderr}`)
  return !!stat && !stat.startsWith('Z')
}
async function until(what: string, ok: () => boolean) {
  for (let i = 0; i < 200; i++) {
    if (ok()) return
    await delay(25)
  }
  assert.fail(`never happened: ${what}`)
}

test('timers and a batch-dispatch poll keep running while the review child waits; its lines are relayed live', async t => {
  const lines = captureStderr(t)
  const wait = 'POST_JOB_OFFLOAD_WAIT label=check-kernel-review reason="pick: pool_saturated"'
  const cli = stubCli(t, `console.error(${JSON.stringify(wait)})\n${block(1000)}${print(PASS)}`)
  let relayedAtPoll = 0
  let polls = 0
  const poll = setInterval(() => {
    polls++
    if (!relayedAtPoll && lines.some(l => l.includes(wait))) relayedAtPoll = polls
  }, 20)
  const verdict = await review(cli)
  clearInterval(poll)
  assert.deepEqual(verdict, PASS)
  assert.ok(polls >= 10, `the dispatch poll ran ${polls} times`)
  assert.ok(relayedAtPoll > 0 && relayedAtPoll < polls, 'the wait line is visible during the wait')
})

test('pass, violation and infra fault map unchanged', async t => {
  for (const [v, code] of [
    [PASS, 0],
    [VIOLATION, 1],
    [FAULT, 75],
    [UNPLACED, 75],
  ] as const)
    assert.deepEqual(await review(stubCli(t, `${print(v)}process.exitCode = ${code}`)), v)
})

test('a killed child, no verdict, or a verdict its exit code disagrees with is an infra fault', async t => {
  captureStderr(t)
  const cases: [string, RegExp][] = [
    [`${print(PASS)}process.kill(process.pid, 'SIGKILL')`, /killed by SIGKILL/],
    [`console.error('checker blew up')`, /exited 0 without a verdict: checker blew up/],
    [`console.log('null')`, /without a verdict/],
    [`${print(PASS)}process.exitCode = 1`, /exited 1 without a verdict: .*"pass"/],
    [`${print(PASS)}process.exitCode = 75`, /exited 75/],
    [`${print(VIOLATION)}process.exitCode = 0`, /exited 0 without a verdict/],
    [print({ kind: 'pass', ok: false, note: '' }), /without a verdict/],
    [print({ kind: 'violation', ok: true, note: 'x' }), /without a verdict/],
    [`${print({ ...FAULT, fault: 'remote' })}process.exitCode = 75`, /exited 75/],
  ]
  for (const [body, note] of cases) {
    const r = await review(stubCli(t, body))
    assert.equal(r.kind, 'infra_fault', body)
    assert.match(r.note, note)
  }
})

test('the existing checker timeout ends the review as an infra fault and kills the whole process group', async t => {
  captureStderr(t)
  const f = gitFaultRepo(t, { conflict: false })
  const pidFile = join(f.dir, 'pids')
  // The checker hangs with a grandchild of its own: SIGKILL of the checker alone would orphan it.
  const checker = join(f.dir, 'checker.mjs')
  writeFileSync(
    checker,
    `import { spawn } from 'node:child_process'\nimport { writeFileSync } from 'node:fs'\n` +
      `const c = spawn('sleep', ['60'], { stdio: 'ignore' })\n` +
      `writeFileSync(${JSON.stringify(pidFile)}, process.pid + ' ' + c.pid)\n${block(60_000)}`,
  )
  // The real range review over that checker, printed as the range CLI prints it.
  const cli = stubCli(
    t,
    `import { reviewCandidateRange } from ${JSON.stringify(lib('merge-train-kernel-review.mts'))}\n` +
      `const v = reviewCandidateRange({ kind: 'worktree', worktree: ${JSON.stringify(f.repo)}, base: 'HEAD', ` +
      `isSpecial: () => false, script: ${JSON.stringify(checker)} })\n` +
      `console.log(JSON.stringify(v))\nprocess.exitCode = 75\n`,
  )
  process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS = '1500'
  t.after(() => delete process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS)
  const r = await review(cli)
  assert.equal(r.kind, 'infra_fault')
  assert.match(r.note, /timed out after 1500ms/)
  const pids = readFileSync(pidFile, 'utf8').split(' ').map(Number)
  await until('checker and grandchild dead', () => pids.every(p => !alive(p)))
})

test('a stopped consumer leaves no review child, even when it is SIGKILLed', async t => {
  const pidFile = join(tempDir(t), 'pid')
  const cli = stubCli(
    t,
    `import { writeFileSync } from 'node:fs'\nwriteFileSync(${JSON.stringify(pidFile)}, String(process.pid))\n${block(60_000)}`,
  )
  const src =
    `import { reviewRangeInChild } from ${JSON.stringify(lib('merge-train-kernel-review-child.mts'))}\n` +
    `await reviewRangeInChild({ kind: 'worktree', worktree: '/wt', base: 'b', alsoKernel: [], cli: ${JSON.stringify(cli)} })`
  const owners = new ProcessGroupSet()
  t.after(() => owners.reapAll())
  for (const sig of ['SIGTERM', 'SIGKILL'] as const) {
    rmSync(pidFile, { force: true })
    const owner = owners.spawn(process.execPath, ['--input-type=module', '-e', src], {
      stdio: 'ignore',
    })
    await until(
      'review child started',
      () => existsSync(pidFile) && !!readFileSync(pidFile, 'utf8'),
    )
    const pid = Number(readFileSync(pidFile, 'utf8'))
    assert.ok(alive(pid))
    owner.kill(sig)
    await until(`review child gone after ${sig}`, () => !alive(pid))
  }
})

test('the default review runs the real range CLI', async t => {
  captureStderr(t)
  const f = gitFaultRepo(t, { conflict: false })
  // An unreadable range is the CLI's own infra fault (exit 75): its note crosses the child boundary intact.
  const r = await mb.defaultKernelReview({
    kind: 'worktree',
    worktree: f.repo,
    base: 'no-such-rev',
    alsoKernel: [],
  })
  assert.equal(r.kind, 'infra_fault')
  assert.match(r.note, /^could not read the candidate diff for R3-05/)
  const cli = spawnSync(
    process.execPath,
    [TRAIN_KERNEL_REVIEW_CLI, '--root', f.repo, '--base', 'no-such-rev', '--json'],
    { encoding: 'utf8' },
  )
  assert.equal(cli.status, 75)
  assert.deepEqual(JSON.parse(cli.stdout), r)
})

test('concurrent reviews of one step share one child, and each awaits it; another base has its own', async t => {
  captureStderr(t)
  const f = gitFaultRepo(t, { conflict: false })
  const seen = join(f.dir, 'seen')
  mkdirSync(seen)
  const cli = stubCli(
    t,
    `import { writeFileSync } from 'node:fs'\n` +
      `writeFileSync(${JSON.stringify(`${seen}/`)} + process.pid, '')\n` +
      `${block(300)}${print(PASS)}`,
  )
  const run = createTipChecks({
    repo: f.repo,
    integration: false,
    stateDir: f.dir,
    landingChecks: async () => ({ ok: true, reason: '' }) as never,
    reviews: createMemberReviews({
      repo: f.repo,
      kernelReview: r => mb.defaultKernelReview(r, cli),
    }),
  })
  const members = [{ name: 'feature', sha: f.sha('feature') }]
  const check = async (base: string) => {
    const { tip } = await buildTipInChild(f.repo, base, members)
    return run(base, tip, members, (_phase, go) => go(), null)
  }
  const [main, fork] = [f.sha('main'), f.sha('main~1')]
  const answers = await Promise.all([main, main, fork].map(check))
  assert.deepEqual(
    answers.map(a => a.kr),
    [PASS, PASS, PASS],
  )
  assert.equal(readdirSync(seen).length, 2)
})

/** A landing batch of `feature`; `kernelReview` undefined leaves merge-batch's own default in place. */
async function batch(
  t: TestContext,
  kernelReview?: (r: ReviewedTree & { base: string }) => object,
  onMain = false,
  mainMoves = false,
) {
  const lines = captureStderr(t)
  const f = gitFaultRepo(t, { conflict: false })
  if (onMain) {
    f.git('rebase', '-q', 'main', 'feature')
    f.git('checkout', '-q', 'main')
  }
  const s = await mb.runMergeBatch(
    {
      repo: f.repo,
      branches: ['feature'],
      base: 'main',
      remoteGate: 'off',
      stateDir: f.dir,
      opusReview: false,
    },
    {
      gate: async () => {
        if (mainMoves) f.git('commit', '-q', '--allow-empty', '-m', 'moved')
        mainMoves = false
        return { ok: true }
      },
      landingChecks: async () => ({ ok: true, reason: '' }),
      skipSync: true,
      ...(kernelReview ? { kernelReview } : {}),
    },
  )
  return { row: s.results[0]!, lines }
}

test('an injected deps.kernelReview still overrides the child at preflight and at landing', async t => {
  let calls = 0
  const { row, lines } = await batch(t, () => (calls++, PASS), false, true)
  assert.equal(row.status, 'MERGED', lines.join(''))
  assert.equal(calls, 2, 'the moved base asks again')
  const refused = await batch(t, () => VIOLATION)
  assert.equal(refused.row.status, 'BLOCKED_KERNEL_REVIEW')
  assert.equal(refused.row.note, VIOLATION.note)
})

test('a branch already on top of main lands on its one preflight review: the tip is the very range it passed', async t => {
  const ranges: string[] = []
  const { row, lines } = await batch(
    t,
    r => {
      const head =
        r.kind === 'commit'
          ? r.commit
          : spawnSync('git', ['rev-parse', 'HEAD'], {
              cwd: r.worktree,
              encoding: 'utf8',
            }).stdout.trim()
      ranges.push(`${r.base}..${head}`)
      return PASS
    },
    true,
  )
  assert.equal(row.status, 'MERGED', lines.join(''))
  assert.equal(ranges.length, 1)
  assert.equal(ranges[0]!.split('..')[1], row.sha, 'the reviewed head is the landed tip')
})

test('without an injected review the preflight verdict comes from the child', async t => {
  // An invalid operator timeout fails the real CLI's review closed before any checker runs.
  process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS = 'nope'
  t.after(() => delete process.env.KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS)
  const { row } = await batch(t)
  assert.equal(row.status, 'GATE_UNAVAILABLE')
  assert.match(row.note, /preflight R3-05 review faulted: .*must be a positive integer/)
})

test('a tip composes in a child while this event loop runs; a child without a result faults every member', async t => {
  captureStderr(t)
  const f = gitFaultRepo(t, { conflict: false })
  const members = [{ name: 'feature', sha: f.sha('feature'), carry: true }]
  let ticks = 0
  const timer = setInterval(() => ticks++, 10)
  const built = await buildTipInChild(f.repo, f.sha('main'), members)
  clearInterval(timer)
  assert.ok(ticks > 3, `the timer ran ${ticks} times`)
  assert.equal(built.included[0], members[0], 'the caller keeps its own member object')
  assert.equal(f.git('rev-parse', `${built.tip}^1`), f.sha('main'))
  // An unreadable base throws in the child: no result, so nobody is composed and nobody is blamed.
  const broken = await buildTipInChild(f.repo, 'no-such-rev', members)
  assert.deepEqual(broken.included, [])
  assert.equal(broken.faults[0]?.fault, 'no_verdict')
  assert.match(broken.faults[0]?.detail ?? '', /tip commit dates unreadable/)
})

test('the compose child loads neither merge-batch.mjs nor the TypeScript compiler', () => {
  // It starts once per composed tip: each of those imports more than doubles its CPU.
  const child = new URL('../scripts/lib/merge-train-compose-child.mts', import.meta.url).href
  const probe = `
    import { registerHooks } from 'node:module'
    const urls = []
    registerHooks({ load: (url, ctx, next) => (urls.push(url), next(url, ctx)) })
    await import(${JSON.stringify(child)})
    console.log(JSON.stringify(urls))
    process.exit(0)`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', probe], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const urls = JSON.parse(r.stdout) as string[]
  assert.ok(urls.includes(child))
  const heavy = /\/scripts\/merge-batch\.mjs$|\/node_modules\/typescript/
  assert.deepEqual(
    urls.filter(u => heavy.test(u)),
    [],
  )
})
