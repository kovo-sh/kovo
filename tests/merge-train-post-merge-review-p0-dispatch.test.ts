/**
 * P0-AUTO-OWN: every open post-merge P0 gets exactly one claimed fix-forward worker (scripts/lib/post-merge-p0-dispatch.mts).
 *   - a P0 review dispatches one `fix-p0-<id>` worker with the opus/auto/auto-merge/auto-repair argv and a lint-clean brief;
 *   - a confirmation-kernel file adds `--allow-kernel --kernel-review`;
 *   - a second run sees the live claim and never dispatches again; a dead claimant is reclaimable once;
 *   - dispatcher exit 2 -> `p0_dispatch_error` + `POST_MERGE_P0_UNOWNED` and the claim is released;
 *   - a landing whose commit carries `Fixes-post-merge: <id>` closes the finding;
 *   - real processes: check-post-merge-review --dispatch-open against a stub scripts/kovo-dispatch.mjs, then
 *     merge-queue-daemon --status (JSON + text) reports owner / claim state / last dispatch error.
 * Hermetic: temp git repos + temp state dirs; injected spawn or a repo-local stub dispatcher (never a real dispatch).
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as pmr from '../scripts/lib/post-merge-review.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
const DAEMON = join(ROOT, 'scripts', 'merge-queue-daemon.mjs')
const { lintWorkerBrief } = (await import(join(ROOT, 'scripts', 'check-worker-brief.mjs'))) as {
  lintWorkerBrief(text: string): { ok: boolean }
}
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'p0-test',
  GIT_AUTHOR_EMAIL: 'p0@test.local',
  GIT_COMMITTER_NAME: 'p0-test',
  GIT_COMMITTER_EMAIL: 'p0@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const ON_ENV = { ...process.env, [p0.AUTODISPATCH_ENV]: '1' }
const KERNEL_FILE = 'src/server/kernel/k.ts'
/**
 * sha256 of buildP0Brief's text for the fixed non-chained finding below: the pre-chain brief plus only step 7 (the
 * `LEASE_WIDEN:` request, P0-LEASE-WIDEN: only trailing request lines are read) and the step-5 `Revert-of:` trailer
 * instruction for the blamed landing's merge, with step 4 = worker-self-check.sh --fix; chain sections never leak in.
 */
const PRE_CHAIN_BRIEF_SHA256 = '20607616feadca4462eff3c4a9f9d099d2ef1b8945a06ab8bba12364139be84c'

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit(
    {
      'src/base.ts': 'export {}\n',
      'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: [KERNEL_FILE] }),
    },
    'base',
  )
  const head = commit(
    { 'src/feature.ts': 'export const f = 1\n', [KERNEL_FILE]: 'export {}\n' },
    'feat',
  )
  return { repo, stateDir, git, commit, base, head }
}
type Env = ReturnType<typeof setup>

/** Injected spawn: writes the dispatcher's output to the log fd, then optionally exits with `code`. */
function fakeSpawn(behavior: { marker?: boolean; out?: string; code?: number }) {
  const calls: Array<{ argv: string[]; cwd: string }> = []
  const fn = ((
    _cmd: string,
    argv: string[],
    opts: { cwd: string; stdio: [unknown, number, number] },
  ) => {
    calls.push({ argv, cwd: opts.cwd })
    if (behavior.marker) writeSync(opts.stdio[2], `${p0.START_MARKER}jobs=1 pool=auto\n`)
    if (behavior.out) writeSync(opts.stdio[2], behavior.out)
    const child = Object.assign(new EventEmitter(), { pid: 900_000 + calls.length, unref() {} })
    if (behavior.code !== undefined) setImmediate(() => child.emit('exit', behavior.code, null))
    return child
  }) as unknown as typeof spawn
  return { fn, calls }
}

const P0 = {
  severity: 'P0',
  ruleId: 'R6',
  file: 'src/feature.ts',
  line: 1,
  edge: 'caller -> callee',
  proof: 'catch {} drops the probe error',
}

async function review(
  env: Env,
  findings: Array<Record<string, unknown>>,
  dispatch: p0.P0DispatchDeps,
  branch = 'agents/feat',
) {
  return pmr.runPostMergeReview(
    {
      repo: env.repo,
      baseSha: env.base,
      headSha: env.head,
      branches: [{ name: branch, sha: env.head }],
      stateDir: env.stateDir,
      queueFile: join(env.stateDir, 'q.json'),
    },
    { review: async () => ({ verdict: 'BLOCK', findings }), say: () => {}, dispatch },
  )
}
const records = (env: Env) => ledger.readLedger(ledger.ledgerPath(env.stateDir)).records
const ownerKinds = (env: Env) =>
  records(env)
    .filter(r => r.kind.startsWith('p0_'))
    .map(r => r.kind)
const openP0Id = (env: Env) => ledger.foldLedger(records(env)).findings.find(ledger.isOpenP0)!.id

describe('post-merge P0 auto-dispatch', () => {
  test('a P0 review dispatches exactly one fix-forward worker with the opus argv and a lint-clean brief', async t => {
    const env = setup(t)
    const sp = fakeSpawn({ marker: true })
    await review(env, [P0], { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5 })
    assert.equal(sp.calls.length, 1)
    const id = openP0Id(env)
    const stream = `fix-p0-${id}`
    const promptFile = join(env.stateDir, 'post-merge-p0', `${id}.prompt.md`)
    const dagFile = join(env.stateDir, 'post-merge-p0', `${id}.dag.json`)
    // The attempt supervisor (post-merge-p0-widen.mts) wraps the dispatcher argv and owns the claim.
    assert.deepEqual(
      sp.calls[0]!.argv,
      p0.p0SupervisorArgv(id, env.stateDir, [
        ...['scripts/kovo-dispatch.mjs', '--dag', dagFile],
        ...['--pool', 'auto', '--auto-merge', '--auto-repair', '1', '--merge-priority', 'critical'],
      ]),
    )
    assert.match(sp.calls[0]!.argv[0]!, /scripts\/lib\/post-merge-p0-widen\.mts$/)
    assert.equal(sp.calls[0]!.cwd, env.repo)
    assert.deepEqual(JSON.parse(readFileSync(dagFile, 'utf8')), [
      {
        stream,
        promptFile,
        model: 'opus',
        mode: 'implement',
        lease: ['src/feature.ts', 'tests/**/feature*.test.*'],
      },
    ])
    const brief = readFileSync(promptFile, 'utf8')
    for (const want of [
      'src/feature.ts:1',
      `${env.base}..${env.head}`,
      'agents/feat',
      `Fixes-post-merge: ${id}`,
      P0.edge,
      P0.proof,
    ])
      assert.ok(brief.includes(want), `brief mentions ${want}`)
    assert.ok(lintWorkerBrief(brief).ok, 'generated brief passes check-worker-brief')
    assert.deepEqual(ownerKinds(env), ['p0_claimed', 'p0_dispatched'])
    assert.ok(
      readFileSync(ledger.p0LogPath(env.stateDir), 'utf8').includes(`POST_MERGE_P0_OWNED id=${id}`),
    )
    const [st] = p0.collectP0Status(env.stateDir, { isAlive: () => true })
    assert.deepEqual(
      [st!.owner, st!.claim, st!.pid, st!.lastDispatchError],
      [stream, 'live', 900_001, null],
    )
  })

  test('a blamed branch / file path carrying a class abbreviation stays verbatim in evidence; the template lints clean', t => {
    // The live failing branch (pmr-294b385948b4): its name trips the abbrev-query-injection brief rule.
    const branch = `agents/c53-w2-w2-${'sq'}li-stepup-wiring`
    const file = `src/server/${'sq'}li-probe.ts`
    const finding = { ...P0, id: 'pmr-0123456789ab', file, branch, blame: 'merge-batch' as const }
    const brief = p0.buildP0Brief(
      { ...finding, base: 'a1', head: 'b2' },
      {
        kernel: true,
        chain: null,
        members: [],
        stall: null,
        landing: { kind: 'range', base: 'a1', head: 'b2' },
      },
    )
    assert.ok(brief.evidence.includes(branch), 'evidence carries the verbatim branch')
    assert.ok(brief.evidence.includes(`${file}:1`), 'evidence carries the verbatim file:line')
    assert.ok(!brief.template.includes(branch) && !brief.template.includes(file))
    assert.ok(!lintWorkerBrief(brief.text).ok, 'the raw terms really are lint-relevant')
    const dir = mkdtempSync(join(tmpdir(), 'kovo-p0-brief-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const tmpl = join(dir, 'template.md')
    writeFileSync(tmpl, brief.template)
    const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'check-worker-brief.mjs'), tmpl], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `template lints clean: ${r.stderr}`)
  })

  test('a confirmation-kernel file adds --allow-kernel --kernel-review; neutralized prose evidence needs no raw-terms flag', async t => {
    const env = setup(t)
    const sp = fakeSpawn({ marker: true })
    const kernelP0 = { ...P0, file: KERNEL_FILE, proof: 'the SSRF guard is skipped' }
    await review(env, [kernelP0], { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5 })
    const spawned = sp.calls[0]!.argv
    const argv = spawned.slice(spawned.indexOf('--') + 1)
    assert.deepEqual(argv.slice(-3), ['--allow-kernel', '--kernel-review', '--sync-kernel-review'])
    assert.ok(!argv.includes('--allow-raw-security-terms'))
    const [job] = JSON.parse(readFileSync(argv[2]!, 'utf8')) as Array<{ promptFile: string }>
    const prompt = readFileSync(job!.promptFile, 'utf8')
    assert.ok(
      prompt.includes('the outbound_readback_oracle guard is skipped'),
      'prose evidence is neutralized',
    )
    assert.ok(lintWorkerBrief(prompt).ok)
    assert.ok(prompt.includes('R3-05 independent kernel'))
    // The fixture landed range has no merge-batch merge: the Revert-of instruction names the whole range.
    assert.ok(
      prompt.includes(`\`Revert-of: ${env.base}..${env.head}\``),
      'dispatcher fills the landing in',
    )
  })

  test('a second run sees the live claim and never dispatches again', async t => {
    const env = setup(t)
    const sp = fakeSpawn({ marker: true })
    const deps = { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5 }
    await review(env, [P0], deps)
    await review(env, [P0], deps)
    const again = await p0.dispatchOpenP0s(
      {
        repo: env.repo,
        stateDir: env.stateDir,
        findings: ledger.foldLedger(records(env)).findings,
      },
      deps,
    )
    assert.equal(sp.calls.length, 1)
    assert.deepEqual(
      again.map(r => [r.status, 'pid' in r ? r.pid : null]),
      [['owned', 900_001]],
    )
    assert.deepEqual(ownerKinds(env), ['p0_claimed', 'p0_dispatched'])
  })

  test('a dead claimant without branch progress is reclaimed once, then the P0 is reported unowned', async t => {
    const env = setup(t)
    const sp = fakeSpawn({ marker: true })
    const dead = { env: ON_ENV, spawn: sp.fn, isAlive: () => false, pollMs: 5, say: () => {} }
    await review(env, [P0], dead)
    const findings = ledger.foldLedger(records(env)).findings
    const second = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings },
      dead,
    )
    assert.equal(second[0]!.status, 'dispatched')
    const third = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings },
      dead,
    )
    assert.equal(third[0]!.status, 'error')
    assert.match(third[0]!.reason!, /reclaim budget already spent/)
    assert.equal(sp.calls.length, 2)
    const claims = records(env).filter(r => r.kind === 'p0_claimed') as Array<{ reclaim: boolean }>
    assert.deepEqual(
      claims.map(c => c.reclaim),
      [false, true],
    )
    // Branch progress on agents/<stream> keeps a dead claimant's ownership only while the branch is in the train.
    const id = openP0Id(env)
    env.git('branch', `agents/fix-p0-${id}`, env.head)
    env.git('checkout', '-q', `agents/fix-p0-${id}`)
    const wip = env.commit({ 'src/feature.ts': 'export const f = 2\n' }, 'wip')
    const trainDead = { ...dead, env: { ...ON_ENV, KOVO_STATE_DIR: env.stateDir } }
    const stalled = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings },
      trainDead,
    )
    assert.equal(
      stalled[0]!.status,
      'error',
      'stalled + reclaim budget spent: unowned, never silent',
    )
    const ticket = { branch: `agents/fix-p0-${id}`, sha: wip, state: 'queued' }
    const queue = { schema: 'kovo.merge-train-queue/v1', entries: [ticket] }
    writeFileSync(join(env.stateDir, 'merge-train-queue.json'), JSON.stringify(queue))
    const fourth = await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings },
      trainDead,
    )
    assert.equal(fourth[0]!.status, 'progressed')
  })

  test('dispatcher exit 2 records p0_dispatch_error + an UNOWNED line and releases the claim', async t => {
    const env = setup(t)
    const sp = fakeSpawn({ code: 2, out: '[kovo-dispatch] BRIEF_LINT_FAILED rule=x\n' })
    const said: string[] = []
    await review(env, [P0], { env: ON_ENV, spawn: sp.fn, pollMs: 5, say: m => said.push(m) })
    const id = openP0Id(env)
    assert.deepEqual(ownerKinds(env), ['p0_claimed', 'p0_dispatch_error'])
    const err = records(env).find(r => r.kind === 'p0_dispatch_error') as { reason: string }
    assert.match(err.reason, /^dispatcher exit 2: .*BRIEF_LINT_FAILED rule=x/)
    const log = readFileSync(ledger.p0LogPath(env.stateDir), 'utf8')
    assert.ok(
      log.includes(`POST_MERGE_P0_UNOWNED id=${id} stream=fix-p0-${id} reason=dispatcher exit 2`),
      log,
    )
    assert.ok(said.some(l => l.startsWith('POST_MERGE_P0_UNOWNED')))
    assert.equal(existsSync(p0.p0ClaimPaths(env.stateDir, id).pidFile), false, 'claim released')
    const [st] = p0.collectP0Status(env.stateDir)
    assert.deepEqual([st!.claim, st!.lastDispatchError?.reason], ['unowned', err.reason])
  })

  test('a spawn error and a missing kernel manifest are dispatch errors, never silent', async t => {
    const env = setup(t)
    const boom = (() => {
      throw new Error('EAGAIN')
    }) as unknown as typeof spawn
    await review(env, [P0], { env: ON_ENV, spawn: boom, say: () => {} })
    rmSync(join(env.repo, 'scripts', 'kernel-manifest.json'))
    const findings = ledger.foldLedger(records(env)).findings
    await p0.dispatchOpenP0s(
      { repo: env.repo, stateDir: env.stateDir, findings },
      { env: ON_ENV, say: () => {} },
    )
    const reasons = (
      records(env).filter(r => r.kind === 'p0_dispatch_error') as Array<{ reason: string }>
    ).map(r => r.reason.split(':')[0])
    assert.deepEqual(reasons, ['spawn error', 'brief'])
  })

  test('KOVO_POST_MERGE_P0_AUTODISPATCH=0 opts out without touching the ledger', async t => {
    const env = setup(t)
    const sp = fakeSpawn({ marker: true })
    await review(env, [P0], { env: { [p0.AUTODISPATCH_ENV]: '0' }, spawn: sp.fn })
    assert.equal(sp.calls.length, 0)
    assert.deepEqual(ownerKinds(env), [])
  })

  test('landing a commit with a Fixes-post-merge trailer closes the finding by that commit', async t => {
    const env = setup(t)
    await review(env, [P0], { env: { [p0.AUTODISPATCH_ENV]: '0' } })
    const id = openP0Id(env)
    const fix = env.commit(
      { 'src/feature.ts': 'export const f = 3\n' },
      `fix it\n\nFixes-post-merge: ${id}`,
    )
    const spawned: string[][] = []
    const out = pmr.startPostMergeReview(
      {
        repo: env.repo,
        baseSha: env.head,
        headSha: fix,
        branches: [{ name: `agents/fix-p0-${id}`, sha: fix }],
        stateDir: env.stateDir,
        queueFile: join(env.stateDir, 'q.json'),
      },
      {
        spawnChild: ((_c: string, args: string[]) => {
          spawned.push(args)
          return Object.assign(new EventEmitter(), { pid: 1, unref() {} })
        }) as unknown as typeof spawn,
      },
    )
    assert.deepEqual(out.closed, [{ id, by: fix }])
    assert.equal(spawned.length, 1, 'the landed fix range is still reviewed')
    const f = ledger.foldLedger(records(env)).findings.find(x => x.id === id)!
    assert.deepEqual([f.status, f.closedBy], ['closed', fix])
    assert.ok(
      readFileSync(ledger.p0LogPath(env.stateDir), 'utf8').includes(
        `POST_MERGE_P0_CLOSED id=${id} by=${fix} via=trailer`,
      ),
    )
  })

  test('a trailer-less fast-forward of the owner branch closes via=owner-branch at the train call site', async t => {
    const env = setup(t)
    await review(env, [P0], { env: { [p0.AUTODISPATCH_ENV]: '0' } })
    const id = openP0Id(env)
    const fix = env.commit({ 'src/feature.ts': 'export const f = 4\n' }, 'chore: implement')
    const out = pmr.startPostMergeReview(
      {
        repo: env.repo,
        baseSha: env.head,
        headSha: fix,
        branches: [{ name: `agents/fix-p0-${id}`, sha: fix }],
        stateDir: env.stateDir,
        queueFile: join(env.stateDir, 'q.json'),
      },
      {
        spawnChild: (() =>
          Object.assign(new EventEmitter(), { pid: 1, unref() {} })) as unknown as typeof spawn,
      },
    )
    assert.deepEqual(out.closed, [{ id, by: fix }])
    assert.ok(
      readFileSync(ledger.p0LogPath(env.stateDir), 'utf8').includes(
        `POST_MERGE_P0_CLOSED id=${id} by=${fix} via=owner-branch`,
      ),
    )
  })
})

describe('closeLandedFixes parses Fixes-post-merge lines from the whole message', () => {
  const CO = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'
  async function twoOpen(t: TestContext) {
    const env = setup(t)
    await review(env, [P0, { ...P0, line: 2, proof: 'second defect' }], {
      env: { [p0.AUTODISPATCH_ENV]: '0' },
    })
    const ids = ledger
      .foldLedger(records(env))
      .findings.filter(ledger.isOpenP0)
      .map(f => f.id)
    assert.equal(ids.length, 2)
    return { env, ids: ids as [string, string] }
  }
  let landed = 0
  function land(env: Env, msg: string) {
    const fix = env.commit({ 'src/feature.ts': `export const f = ${++landed + 10}\n` }, msg)
    const said: string[] = []
    const closed = p0.closeLandedFixes(
      { repo: env.repo, baseSha: env.head, headSha: fix, branches: [], stateDir: env.stateDir },
      m => said.push(m),
    )
    return { fix, closed, said }
  }
  const status = (env: Env, id: string) =>
    ledger.foldLedger(records(env)).findings.find(x => x.id === id)!.status

  test('a trailer in the final paragraph closes', async t => {
    const { env, ids } = await twoOpen(t)
    const { fix, closed } = land(env, `fix\n\nbody\n\nFixes-post-merge: ${ids[0]}\n${CO}`)
    assert.deepEqual(closed, [{ id: ids[0], by: fix }])
    assert.equal(status(env, ids[1]), 'open')
  })

  test('a Fixes line in its own paragraph before a separate Co-Authored-By paragraph closes', async t => {
    const { env, ids } = await twoOpen(t)
    const { fix, closed } = land(env, `fix\n\nbody\n\nFixes-post-merge: ${ids[0]}\n\n${CO}`)
    assert.deepEqual(closed, [{ id: ids[0], by: fix }])
  })

  test('a prose line mentioning the key mid-sentence does not close', async t => {
    const { env, ids } = await twoOpen(t)
    const { closed, said } = land(
      env,
      `fix\n\nThe brief says to add Fixes-post-merge: ${ids[0]} at the end.\n\n${CO}`,
    )
    assert.deepEqual(closed, [])
    assert.deepEqual(said, [])
    assert.equal(status(env, ids[0]), 'open')
  })

  test('two ids on one line both close (deduped)', async t => {
    const { env, ids } = await twoOpen(t)
    const { fix, closed } = land(
      env,
      `fix\n\nFixes-post-merge: ${ids[0]}, ${ids[1]} ${ids[0]}\n\n${CO}`,
    )
    assert.deepEqual(closed.map(c => c.id).sort(), [...ids].sort())
    assert.ok(closed.every(c => c.by === fix))
  })

  test('an already-closed id is skipped with the SKIPPED line', async t => {
    const { env, ids } = await twoOpen(t)
    const first = land(env, `fix\n\nFixes-post-merge: ${ids[0]}\n${CO}`)
    assert.equal(first.closed.length, 1)
    env.head = first.fix
    const { fix, closed, said } = land(env, `again\n\nFixes-post-merge: ${ids[0]}\n\n${CO}`)
    assert.deepEqual(closed, [])
    assert.deepEqual(said, [
      `POST_MERGE_P0_CLOSE_SKIPPED id=${ids[0]} by=${fix} via=trailer reason=closed`,
    ])
  })

  /**
   * Land `agents/<branch>` onto main as the train does: a plain fast-forward (no merge commit) or a merge-batch
   * merge. The owner binding reads only the train's landed branch set, never commit subjects.
   */
  function landBranch(env: Env, branch: string, msg: string, mode: 'ff' | 'merge' = 'ff') {
    env.git('checkout', '-q', '-b', `agents/${branch}`, env.head)
    const tip = env.commit({ 'src/feature.ts': `export const f = ${++landed + 10}\n` }, msg)
    env.git('checkout', '-q', 'main')
    const tree = env.git('rev-parse', `${tip}^{tree}`)
    const subject = `Merge agents/${branch} (merge batch)`
    const head =
      mode === 'ff' ? tip : env.git('commit-tree', tree, '-p', env.head, '-p', tip, '-m', subject)
    env.git('update-ref', 'refs/heads/main', head)
    const said: string[] = []
    const closed = p0.closeLandedFixes(
      {
        repo: env.repo,
        baseSha: env.head,
        headSha: head,
        branches: [{ name: `agents/${branch}`, sha: tip }],
        stateDir: env.stateDir,
      },
      m => said.push(m),
    )
    return { head, tip, closed, said }
  }

  for (const mode of ['ff', 'merge'] as const)
    test(`a ${mode} landing of the owner stream closes a trailer-less fix via=owner-branch`, async t => {
      const { env, ids } = await twoOpen(t)
      const { tip, closed, said } = landBranch(
        env,
        `fix-p0-${ids[0]}`,
        `chore(fix-p0-${ids[0]}): implement`,
        mode,
      )
      if (mode === 'ff') assert.equal(env.git('rev-list', '--merges', `${tip}~1..${tip}`), '')
      assert.deepEqual(closed, [{ id: ids[0], by: tip }])
      assert.deepEqual(said, [`POST_MERGE_P0_CLOSED id=${ids[0]} by=${tip} via=owner-branch`])
      assert.equal(status(env, ids[0]), 'closed')
      assert.equal(status(env, ids[1]), 'open')
    })

  test('owner branch + trailer on the same id closes once, trailer commit wins', async t => {
    const { env, ids } = await twoOpen(t)
    const { tip, closed, said } = landBranch(
      env,
      `fix-p0-${ids[0]}`,
      `fix\n\nFixes-post-merge: ${ids[0]}\n${CO}`,
    )
    assert.deepEqual(closed, [{ id: ids[0], by: tip }])
    assert.deepEqual(said, [`POST_MERGE_P0_CLOSED id=${ids[0]} by=${tip} via=trailer`])
  })

  test('unrelated or merely id-bearing landed branches close nothing', async t => {
    const { env, ids } = await twoOpen(t)
    for (const branch of [
      'fix-g2-explore-429-pacing',
      `notes-${ids[0]}`,
      `fix-p0-${ids[0]}-followup`,
      `wip/fix-p0-${ids[0]}`,
    ]) {
      const out = landBranch(env, branch, 'chore: implement')
      assert.deepEqual([out.closed, out.said], [[], []], branch)
      env.head = out.head
    }
    assert.deepEqual([status(env, ids[0]), status(env, ids[1])], ['open', 'open'])
  })

  test('a merge-batch subject naming the owner stream does not bind without the landed branch', async t => {
    const { env, ids } = await twoOpen(t)
    const tip = env.commit({ 'src/feature.ts': `export const f = ${++landed + 10}\n` }, 'x')
    const subj = `Merge agents/fix-p0-${ids[0]} (merge batch)`
    const fake = env.git(
      'commit-tree',
      env.git('rev-parse', `${tip}^{tree}`),
      '-p',
      tip,
      '-m',
      subj,
    )
    const said: string[] = []
    const closed = p0.closeLandedFixes(
      { repo: env.repo, baseSha: env.head, headSha: fake, branches: [], stateDir: env.stateDir },
      m => said.push(m),
    )
    assert.deepEqual([closed, said], [[], []])
  })
})

const DEFER_TICKET = 'OOB-UNIFIED-CUSTODY-REFACTOR'
function writeDeferRules(env: Env, body: unknown) {
  writeFileSync(
    p0.p0DeferPath(env.stateDir),
    typeof body === 'string' ? body : JSON.stringify(body),
  )
}
const deferRule = (extra: Record<string, unknown> = {}) => ({
  rules: [
    { ticket: DEFER_TICKET, pathPrefixes: ['src/feature'], reason: 'folded into c55 M3', ...extra },
  ],
})

describe('post-merge P0 deferral under a structural ticket', () => {
  test('a matching rule defers: no claim, no dispatch, ledgered once, and the P0 stays open', async t => {
    const env = setup(t)
    writeDeferRules(env, deferRule())
    const sp = fakeSpawn({ marker: true })
    const said: string[] = []
    const deps = {
      env: ON_ENV,
      spawn: sp.fn,
      isAlive: () => true,
      pollMs: 5,
      say: (m: string) => said.push(m),
    }
    await review(env, [P0], deps)
    const id = openP0Id(env)
    const again = await p0.dispatchOpenP0s(
      {
        repo: env.repo,
        stateDir: env.stateDir,
        findings: ledger.foldLedger(records(env)).findings,
      },
      deps,
    )
    assert.equal(sp.calls.length, 0, 'never dispatched')
    assert.deepEqual(
      again.map(r => r.status),
      ['deferred'],
    )
    assert.deepEqual(ownerKinds(env), ['p0_deferred'], 'ledgered once per id, never claimed')
    const deferred = records(env).find(r => r.kind === 'p0_deferred')
    assert.deepEqual(
      { ...deferred, ts: '' },
      { kind: 'p0_deferred', id, ticket: DEFER_TICKET, reason: 'folded into c55 M3', ts: '' },
    )
    assert.equal(existsSync(p0.p0ClaimPaths(env.stateDir, id).pidFile), false, 'no claim file')
    const line = `POST_MERGE_P0_DEFERRED id=${id} ticket=${DEFER_TICKET} file=src/feature.ts`
    assert.equal(said.filter(l => l === line).length, 2, 'printed on every pass')
    assert.ok(ledger.foldLedger(records(env)).findings.some(ledger.isOpenP0), 'still open')
    const [st] = p0.collectP0Status(env.stateDir)
    assert.deepEqual([st!.claim, st!.deferredTicket], ['deferred', DEFER_TICKET])
  })

  test('a non-matching rule leaves dispatch as before', async t => {
    const env = setup(t)
    writeDeferRules(env, {
      rules: [{ ticket: DEFER_TICKET, pathPrefixes: ['src/server/'], reason: 'x' }],
    })
    const sp = fakeSpawn({ marker: true })
    await review(env, [P0], { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5 })
    assert.equal(sp.calls.length, 1)
    assert.deepEqual(ownerKinds(env), ['p0_claimed', 'p0_dispatched'])
  })

  test('a malformed rules file fails closed to no deferrals with one warning', async t => {
    for (const bad of ['{not json', { rules: [{ ticket: DEFER_TICKET, pathPrefixes: 'src/' }] }]) {
      const env = setup(t)
      writeDeferRules(env, bad)
      const sp = fakeSpawn({ marker: true })
      const said: string[] = []
      await review(env, [P0], {
        env: ON_ENV,
        spawn: sp.fn,
        isAlive: () => true,
        pollMs: 5,
        say: m => said.push(m),
      })
      assert.equal(sp.calls.length, 1, 'dispatched despite the rules file')
      assert.deepEqual(ownerKinds(env), ['p0_claimed', 'p0_dispatched'])
      const warnings = said.filter(l => l.startsWith('POST_MERGE_P0_DEFER_RULES_INVALID'))
      assert.equal(warnings.length, 1, said.join('\n'))
    }
  })

  test('an expired rule does not apply; a future until still defers', async t => {
    const expired = setup(t)
    writeDeferRules(expired, deferRule({ until: '2000-01-01T00:00:00Z' }))
    const sp = fakeSpawn({ marker: true })
    await review(expired, [P0], { env: ON_ENV, spawn: sp.fn, isAlive: () => true, pollMs: 5 })
    assert.equal(sp.calls.length, 1)
    assert.deepEqual(ownerKinds(expired), ['p0_claimed', 'p0_dispatched'])
    const live = setup(t)
    writeDeferRules(live, deferRule({ until: '2999-01-01' }))
    await review(live, [P0], {
      env: ON_ENV,
      spawn: sp.fn,
      isAlive: () => true,
      pollMs: 5,
      say: () => {},
    })
    assert.equal(sp.calls.length, 1)
    assert.deepEqual(ownerKinds(live), ['p0_deferred'])
  })

  test('real process: --dispatch-open defers, --list-open marks it, --fail-on-open still blocks', async t => {
    const env = setup(t)
    writeFileSync(join(env.repo, 'scripts', 'kovo-dispatch.mjs'), 'process.exit(3)\n')
    writeDeferRules(env, deferRule())
    await review(env, [P0], { env: { [p0.AUTODISPATCH_ENV]: '0' } })
    const id = openP0Id(env)
    const hermetic = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
    )
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [CHECK, ...args, '--state-dir', env.stateDir], {
        cwd: env.repo,
        encoding: 'utf8',
        env: { ...hermetic, [p0.AUTODISPATCH_ENV]: '1' },
        timeout: 10_000,
      })
    const dispatch = run('--dispatch-open', '--root', env.repo)
    assert.equal(dispatch.status, 0, dispatch.stderr)
    assert.match(
      dispatch.stdout.trim(),
      new RegExp(`^DEFERRED ${id} fix-p0-${id} reason=${DEFER_TICKET}: `),
    )
    assert.ok(dispatch.stderr.includes(`POST_MERGE_P0_DEFERRED id=${id} ticket=${DEFER_TICKET}`))
    const list = run('--list-open')
    assert.equal(list.status, 0, list.stderr)
    assert.match(
      list.stdout,
      new RegExp(`OPEN P0 ${id} R6 .*src/feature.ts:1 deferred=${DEFER_TICKET}`),
    )
    const json = run('--list-open', '--json')
    assert.equal(JSON.parse(json.stdout).openP0[0].deferred.ticket, DEFER_TICKET)
    const fail = run('--fail-on-open', '--json')
    assert.equal(fail.status, 1, 'a deferred P0 still blocks flips/releases')
    assert.equal(JSON.parse(fail.stdout).openP0Count, 1)
  })
})

describe('P0 dispatch + status (real processes)', () => {
  test('check-post-merge-review --dispatch-open runs the repo dispatcher; daemon --status reports the owner', async t => {
    const env = setup(t)
    const argvFile = join(env.stateDir, 'dispatch-argv.json')
    writeFileSync(
      join(env.repo, 'scripts', 'kovo-dispatch.mjs'),
      `import { writeFileSync } from 'node:fs'\n` +
        `writeFileSync(process.env.FAKE_ARGV_FILE, JSON.stringify(process.argv.slice(2)))\n` +
        `process.stderr.write(${JSON.stringify(p0.START_MARKER)} + 'jobs=1\\n')\n`,
    )
    await review(env, [P0], { env: { [p0.AUTODISPATCH_ENV]: '0' } })
    const id = openP0Id(env)
    const hermetic = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
    )
    // The holder sources resolve the merge-train queue / worker registry from the state root: pin it to the fixture
    // so a host queue with in-flight tickets (absent from this repo -> queue_unreadable) never coalesces the P0.
    const runEnv = {
      ...hermetic,
      KOVO_GATE_STATE_DIR: env.stateDir,
      KOVO_STATE_DIR: env.stateDir,
      [p0.AUTODISPATCH_ENV]: '1',
      FAKE_ARGV_FILE: argvFile,
    }
    const cli = spawnSync(
      process.execPath,
      [CHECK, '--dispatch-open', '--json', '--state-dir', env.stateDir, '--root', env.repo],
      { cwd: env.repo, encoding: 'utf8', env: runEnv, timeout: 10_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    assert.deepEqual(
      JSON.parse(cli.stdout).outcomes.map((o: { status: string }) => o.status),
      ['dispatched'],
    )
    const argv = JSON.parse(readFileSync(argvFile, 'utf8')) as string[]
    assert.equal(argv[0], '--dag')
    const [job] = JSON.parse(readFileSync(argv[1]!, 'utf8')) as Array<{ stream: string }>
    assert.equal(job!.stream, `fix-p0-${id}`)
    const lane = argv.indexOf('--merge-priority')
    assert.deepEqual(
      argv.slice(lane, lane + 2),
      ['--merge-priority', 'critical'],
      'P0 fix-forwards ride the critical lane',
    )

    // The stub exits with no worker RESULT: an infra fault. Its supervisor ledgers the retryable p0_attempt_fault
    // (unowned for the retry timer's backoff), never the terminal needs-owner state.
    const until = Date.now() + 10_000
    while (!records(env).some(r => r.kind === 'p0_attempt_fault' && r.id === id))
      if (Date.now() > until) assert.fail('the attempt supervisor never ledgered p0_attempt_fault')
      else await new Promise(r => setTimeout(r, 25))
    assert.ok(
      !records(env).some(r => r.kind === 'p0_needs_owner'),
      'an infra fault is never terminal',
    )
    const stateEnv = {
      ...hermetic,
      KOVO_GATE_STATE_DIR: env.stateDir,
      KOVO_STATE_DIR: env.stateDir,
    }
    const status = (extra: string[]) =>
      spawnSync(process.execPath, [DAEMON, '--status', '--repo', env.repo, ...extra], {
        cwd: env.repo,
        encoding: 'utf8',
        env: stateEnv,
        timeout: 10_000,
      })
    const json = status(['--json'])
    assert.equal(json.status, 0, json.stderr)
    const [row] = JSON.parse(json.stdout).postMergeP0
    assert.deepEqual(
      [row.id, row.owner, row.claim],
      [id, `fix-p0-${id}`, 'unowned'],
      'the stub dispatcher exited without a worker result: retryable',
    )
    const text = status([])
    assert.equal(text.status, 0, text.stderr)
    assert.match(
      text.stdout,
      new RegExp(
        `post_merge_p0: +${id} src/feature.ts:1 age=\\d+m owner=fix-p0-${id} claim=unowned`,
      ),
    )
  })
})

describe('chained P0 fix-forward (second patch in one subsystem)', () => {
  const PRED = 'pmr-aaaaaaaaaaaa'
  const PRED_FINDING = {
    kind: 'finding' as const,
    id: PRED,
    reviewId: 'rv-pred',
    severity: 'P0' as const,
    ruleId: 'R8',
    file: 'src/custody.ts',
    line: 42,
    edge: 'heal -> publish',
    proof: 'heal keeps the generation\nso a later degrade republishes it',
    branch: 'agents/feat-old',
    blame: 'merge-batch',
    landed: ['agents/feat-old'],
    base: 'a0',
    head: 'b0',
    status: 'open' as const,
    ts: new Date().toISOString(),
  }

  async function chained(t: TestContext, { predInLedger }: { predInLedger: boolean }) {
    const env = setup(t)
    if (predInLedger) {
      ledger.appendLedger(ledger.ledgerPath(env.stateDir), [PRED_FINDING])
      ledger.closeFinding(ledger.ledgerPath(env.stateDir), PRED, 'c0ffee', { kind: 'fix' })
    }
    const sp = fakeSpawn({ marker: true })
    const said: string[] = []
    const deps = {
      env: ON_ENV,
      spawn: sp.fn,
      isAlive: () => true,
      pollMs: 5,
      say: (m: string) => said.push(m),
    }
    const out = await pmr.runPostMergeReview(
      {
        repo: env.repo,
        baseSha: env.base,
        headSha: env.head,
        branches: [{ name: `agents/fix-p0-${PRED}`, sha: env.head }],
        stateDir: env.stateDir,
        queueFile: join(env.stateDir, 'q.json'),
      },
      { review: async () => ({ verdict: 'BLOCK', findings: [P0] }), say: () => {}, dispatch: deps },
    )
    assert.ok(out, 'review ran')
    const id = ledger
      .foldLedger(records(env))
      .findings.find(f => ledger.isOpenP0(f) && f.id !== PRED)!.id
    const prompt = readFileSync(join(env.stateDir, 'post-merge-p0', `${id}.prompt.md`), 'utf8')
    return { env, sp, said, id, prompt }
  }

  test('a P0 blamed on a predecessor fix-forward branch gets the chain section, quoted predecessor evidence, a p0_chain row and a status line', async t => {
    const { env, sp, said, id, prompt } = await chained(t, { predInLedger: true })
    assert.equal(sp.calls.length, 1, 'still auto-owned and dispatched')
    const [template, evidence] = prompt.split('## Quoted reviewer evidence')
    assert.ok(template!.includes('## Second fix-forward in this subsystem'))
    assert.ok(template!.includes('rule 6') && template!.includes('rule 8'))
    assert.ok(template!.includes(`\`${PRED}\``))
    for (const raw of ['src/custody.ts', 'heal -> publish', 'heal keeps the generation'])
      assert.ok(
        !template!.includes(raw) && evidence!.includes(raw),
        `${raw} only in quoted evidence`,
      )
    assert.ok(evidence!.includes(`predecessor ${PRED} file:\n    src/custody.ts:42`))
    assert.ok(evidence!.includes('    so a later degrade republishes it'))
    assert.ok(lintWorkerBrief(template!).ok, 'chain template lints clean on its own')
    const chains = records(env).filter(r => r.kind === 'p0_chain')
    assert.deepEqual(
      chains.map(r => [r.id, r.predecessor, r.predecessorInLedger]),
      [[id, PRED, true]],
    )
    const line = `POST_MERGE_P0_CHAIN id=${id} predecessor=${PRED} file=src/feature.ts`
    assert.ok(said.includes(line), 'printed to stdout')
    assert.ok(readFileSync(ledger.p0LogPath(env.stateDir), 'utf8').includes(line), 'logged')
    const rows = p0.collectP0Status(env.stateDir, { isAlive: () => true })
    assert.deepEqual(rows.find(r => r.id === id)!.chain, {
      predecessor: PRED,
      predecessorInLedger: true,
    })
    assert.match(
      p0.p0StatusLines(rows).join('\n'),
      new RegExp(`${id} .* claim=live chain=${PRED}$`, 'm'),
    )
  })

  test('a predecessor missing from the ledger still dispatches and is flagged (not in ledger)', async t => {
    const { env, sp, said, id, prompt } = await chained(t, { predInLedger: false })
    assert.equal(sp.calls.length, 1)
    assert.ok(
      said.includes(
        `POST_MERGE_P0_CHAIN id=${id} predecessor=${PRED} (not in ledger) file=src/feature.ts`,
      ),
    )
    assert.ok(prompt.includes(`Predecessor \`${PRED}\` is not in the ledger`))
    assert.ok(!prompt.includes(`predecessor ${PRED} file:`))
    assert.deepEqual(
      records(env)
        .filter(r => r.kind === 'p0_chain')
        .map(r => r.predecessorInLedger),
      [false],
    )
    const lines = p0.p0StatusLines(p0.collectP0Status(env.stateDir, { isAlive: () => true }))
    assert.match(lines.join('\n'), new RegExp(`chain=${PRED}\\(not-in-ledger\\)`))
  })

  test('real process: merge-queue-daemon --status reports the chain (text + JSON)', t => {
    const env = setup(t)
    const id = 'pmr-cccccccccccc'
    ledger.appendLedger(ledger.ledgerPath(env.stateDir), [
      { ...PRED_FINDING, id, file: 'src/feature.ts', line: 1, branch: `agents/fix-p0-${PRED}` },
      {
        kind: 'p0_chain',
        id,
        predecessor: PRED,
        predecessorInLedger: false,
        ts: new Date().toISOString(),
      },
    ])
    const hermetic = Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^KOVO_(?:GATE_)?STATE_DIR$/.test(k)),
    )
    const status = (extra: string[]) =>
      spawnSync(process.execPath, [DAEMON, '--status', '--repo', env.repo, ...extra], {
        cwd: env.repo,
        encoding: 'utf8',
        env: { ...hermetic, KOVO_GATE_STATE_DIR: env.stateDir, KOVO_STATE_DIR: env.stateDir },
        timeout: 10_000,
      })
    const text = status([])
    assert.equal(text.status, 0, text.stderr)
    assert.match(
      text.stdout,
      new RegExp(`post_merge_p0: +${id} .* chain=${PRED}\\(not-in-ledger\\)`),
    )
    const json = status(['--json'])
    assert.equal(json.status, 0, json.stderr)
    assert.deepEqual(JSON.parse(json.stdout).postMergeP0[0].chain, {
      predecessor: PRED,
      predecessorInLedger: false,
    })
  })

  test('a non-chained finding briefs byte-identically to the pre-chain brief', () => {
    const f = {
      ...P0,
      id: 'pmr-0123456789ab',
      proof: 'catch {} drops the probe error\nsecond line',
      branch: 'agents/feat',
      blame: 'merge-batch',
      base: 'a1',
      head: 'b2',
    }
    assert.equal(p0.p0ChainOf(f, [{ ...PRED_FINDING }]), null)
    const landing = { kind: 'merge', sha: 'c'.repeat(40) } as const
    const text = p0.buildP0Brief(f, {
      kernel: false,
      chain: null,
      members: [],
      stall: null,
      landing,
    }).text
    assert.equal(createHash('sha256').update(text).digest('hex'), PRE_CHAIN_BRIEF_SHA256)
  })

  test('the first owner branch in a comma-joined blame is the predecessor', () => {
    const chain = p0.p0ChainOf(
      { branch: `agents/x, agents/fix-p0-${PRED},agents/fix-p0-pmr-bbbbbbbbbbbb` },
      [],
    )
    assert.deepEqual(chain, { predecessorId: PRED, predecessor: null })
    assert.equal(p0.p0ChainOf({ branch: `agents/fix-p0-${PRED}-v2` }, []), null)
  })
})

test('merge-batch table reports trailer-closed findings and a failed close scan (pmr-4cd6871ee32c)', async () => {
  const { formatTable } = await import('../scripts/lib/merge-batch-cli.mts')
  const base = {
    base: 'main',
    baseSha: 'a'.repeat(40),
    dryRun: false,
    gateCalls: 1,
    elapsedMs: 1000,
  }
  const row = {
    branch: 'agents/x',
    status: 'MERGED',
    sha: 'b'.repeat(40),
    elapsedMs: 1000,
    note: '',
  }
  const table = formatTable({
    ...base,
    results: [row],
    merged: ['agents/x'],
    postMergeReview: {
      started: true,
      reviewId: 'r1',
      logPath: '/l',
      closed: [{ id: 'pmr-0123456789ab', by: 'c'.repeat(40) }],
    },
  })
  assert.match(table, /^merge-batch: post-merge findings closed pmr-0123456789ab@cccccccc$/m)
  const failed = formatTable({
    ...base,
    results: [row],
    merged: ['agents/x'],
    postMergeReview: {
      started: true,
      reviewId: 'r1',
      logPath: '/l',
      closed: [],
      closeError: 'git log failed',
    },
  })
  assert.match(failed, /^merge-batch: post-merge finding close FAILED: git log failed$/m)
})
