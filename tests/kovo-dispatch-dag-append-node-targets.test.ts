/**
 * `--append` nodes carry per-node `targetBranch` / `promoteMain` but never pass the CLI-startup effective-target
 * check (`validateTargetOpts` -> `dagNodeTargetProblem`). The runner re-checks every node's effective target at launch and fails closed: a
 * `promoteMain` node with no target never runs as a plain main-bound job. Real `--append` CLI entry
 * (`runKovoDispatch` -> `planAppend` -> `parseDagEntry`) into a live in-process `runDagDispatch`.
 */
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'

type Fn = (...a: any[]) => any
const lib = (rel: string) => new URL(`../scripts/${rel}`, import.meta.url).href
const { normalizeJob, runKovoDispatch } = (await import(lib('kovo-dispatch.mjs'))) as Record<
  string,
  Fn
>
const { runDagDispatch } = (await import(lib('lib/kovo-dispatch-dag.mjs'))) as Record<string, Fn>
const { KovoDispatchUsageError } = (await import(lib('lib/kovo-dispatch-results.mjs'))) as {
  KovoDispatchUsageError: new (message: string) => Error
}

const CUTOVER = 'agents/c108-cutover'
const BRIEF = 'Add a unit test for the parser seam and keep it deterministic.\n'

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-append-target-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_WORKTREES_DIR: join(root, 'worktrees'),
    HOME: root,
  }
  const brief = (name: string) => {
    const p = join(root, `${name}.md`)
    writeFileSync(p, BRIEF)
    return p
  }
  return { root, repo, env, brief }
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(cond: () => boolean, what: () => string, ms = 4000) {
  const deadline = Date.now() + ms
  while (!cond()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what()}`)
    await sleep(15)
  }
}

function sink() {
  const o = { text: '' }
  return { o, w: { write: (c: string) => ((o.text += c), true) } }
}

/** A live `--dag` run whose `hold` node parks until released; appended nodes run through the stubbed executor. */
async function liveRun(t: TestContext, external: boolean, appended: Record<string, unknown>[]) {
  const fx = fixture(t)
  const hold = {
    id: 'hold',
    kind: 'job',
    dependsOn: [],
    job: normalizeJob({ stream: 'hold', promptFile: fx.brief('hold') }, { baseDir: fx.root }),
  }
  let release: () => void = () => {}
  const held = new Promise<void>(r => (release = r))
  const seen: string[] = []
  const executePlan = async (_p: unknown, o: any) => {
    const stream = o.jobs[0].stream
    seen.push(`run ${stream} target=${o.targetBranch} promote=${o.promoteMain}`)
    if (stream === 'hold') await held
    const row = { stream, mode: 'implement', model: 'opus', branch: `agents/${stream}`, exit: 0 }
    return { exitCode: 0, rows: [{ ...row, detail: null }] }
  }
  const out = sink()
  const err = sink()
  const mainRepo = dirname(
    execFileSync(
      'git',
      ['-C', fx.repo, 'rev-parse', '--path-format=absolute', '--git-common-dir'],
      {
        encoding: 'utf8',
      },
    ).trim(),
  )
  const host = {
    planFor: () => ({ repoRoot: fx.repo, ...(external ? { external: true } : {}) }),
    executePlan,
    poolOk: () => true,
    env: fx.env,
    stdout: out.w,
    stderr: err.w,
    signalTarget: {},
    nodeTarget: {
      ensure: async (o: any) => (seen.push(`ensure ${o.targetBranch}`), { ok: true }),
      promote: async (o: any, code: number) => (seen.push(`promote ${o.targetBranch}`), code),
    },
    openLiveRun: (p: any) =>
      openDagRun({
        env: fx.env,
        repo: mainRepo,
        baseRef: p.baseSha ?? 'HEAD',
        waveTitle: 'wave',
        appendWindowSec: 1800,
        normalizeJob,
        UsageError: KovoDispatchUsageError,
        say: l => err.w.write(`${l}\n`),
        pollMs: 20,
      }),
  }
  const opts = { dag: [hold], jobs: [hold.job], autoMerge: true, targetBranch: null }
  const done = runDagDispatch(opts, host)
  await until(
    () => /run_id=(\S+)/.test(err.o.text),
    () => err.o.text,
  )
  const runId = /run_id=(\S+)/.exec(err.o.text)![1]!
  const entries = appended.map(e => ({ ...e, promptFile: fx.brief(String(e.stream)) }))
  const extra = join(fx.root, 'extra.json')
  writeFileSync(extra, JSON.stringify(entries))
  const app = { out: sink(), err: sink() }
  const appCode = await runKovoDispatch(['--append', runId, '--dag', extra], {
    env: fx.env,
    cwd: fx.repo,
    stdout: app.out.w,
    stderr: app.err.w,
  })
  assert.equal(appCode, 0, `the appender only checks node shape: ${app.err.o.text}`)
  const ids = appended.map(e => String(e.stream))
  await until(
    () => ids.every(id => err.o.text.includes(`DAG_DONE id=${id} `)),
    () => err.o.text,
  )
  release()
  const code = await done
  return { code, seen, err: err.o.text, out: out.o.text }
}

describe('--append per-node targets fail closed at launch', () => {
  it('promoteMain without a targetBranch and a target equal to a job branch never run', async t => {
    const r = await liveRun(t, false, [
      { stream: 'late-promote', promoteMain: true },
      { stream: 'late-clash', targetBranch: 'agents/hold' },
      { stream: 'late-ok', targetBranch: CUTOVER, promoteMain: true },
    ])
    assert.notEqual(r.code, 0, r.out)
    assert.match(
      r.err,
      /DAG_NODE_TARGET_REFUSED id=late-promote reason="--dag node late-promote: promoteMain requires a targetBranch"/,
    )
    assert.match(
      r.err,
      /DAG_NODE_TARGET_REFUSED id=late-clash reason=".*targetBranch agents\/hold is also job hold's own branch"/,
    )
    assert.ok(!r.seen.some(s => s.startsWith('run late-promote ')), r.seen.join('\n'))
    assert.ok(!r.seen.some(s => s.startsWith('run late-clash ')), r.seen.join('\n'))
    // positive control: a consistent appended target still syncs, runs and promotes
    assert.ok(r.seen.includes(`run late-ok target=${CUTOVER} promote=true`), r.seen.join('\n'))
    assert.ok(r.seen.includes(`promote ${CUTOVER}`), r.seen.join('\n'))
  })

  it('an appended target node on an external repo syncs and runs (no opt-in resolver to refuse)', async t => {
    const r = await liveRun(t, true, [{ stream: 'late-ext', targetBranch: CUTOVER }])
    assert.equal(r.code, 0, r.err)
    assert.doesNotMatch(r.err, /DAG_NODE_TARGET_REFUSED/)
    assert.ok(r.seen.includes(`ensure ${CUTOVER}`), r.seen.join('\n'))
    assert.ok(
      r.seen.some(s => s.startsWith(`run late-ext target=${CUTOVER} `)),
      r.seen.join('\n'),
    )
  })
})
