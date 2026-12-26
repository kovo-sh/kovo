/**
 * The lease-widened retry lints its brief for the models that really run it, exactly like the first dispatch: a codex
 * job is exempt from the Claude-only wording rules at both, a Claude job (or a codex job that may spill to Opus) at
 * neither. Real `runKovoDispatch` on a real git repo; only run-batch (the worker boundary) is stubbed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { JOB_DONE_RESULT_SCHEMA } from '../scripts/lib/harness-contracts.mts'
import { noCommitsResult } from '../scripts/lib/no-commits-outcome.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const { runKovoDispatch } = await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)

const STREAM = 'feat-widen'
/** Trips the `claudeOnly` rule `real-advisory-id` (it applies to briefs that also run things), and no all-backend rule. */
const CLAUDE_ONLY_WORDING = 'Rename the fixture for CVE-2024-12345, then run its test.'
const LOCAL = { name: 'local' }
/** Local is not attested: codex runs on w0 and may spill to Opus on w1. */
const SPILL_POOL = [
  { name: 'local', codexAttested: false },
  { name: 'w0', host: 'w0', codexAttested: true },
  { name: 'w1', host: 'w1' },
]

interface Case {
  readonly model: string
  readonly brief: string
  /** The file the first worker asks for with `LEASE_WIDEN:`. */
  readonly request: string
  readonly pool?: readonly object[]
}

async function dispatch(t: TestContext, c: Case) {
  const root = mkdtempSync(join(tmpdir(), 'lease-widen-lint-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env: Record<string, string> = {
    // CI set would default the pool to `local`, where codex is not attested.
    ...hermeticHostEnv(join(root, 'host'), { CI: '' }),
    KOVO_WORKTREES_DIR: join(root, 'wts'),
  }
  const state = env.KOVO_STATE_DIR!
  writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(c.pool ?? [LOCAL]))
  writeFileSync(join(state, 'housekeeping.last-run'), `${new Date().toISOString()}\n`) // not due: no detached child
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  writeFileSync(join(repo, 'scripts', 'lib', 'a.mts'), 'export const a = 1\n')
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '-A'],
    ['commit', '-qm', 'init'],
  ]) {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  const promptFile = join(root, 'brief.md')
  writeFileSync(promptFile, `# Update the helper\n\n${c.brief}\n`)
  const log: string[] = []
  const sink = { write: (s: string) => (log.push(s), true) }
  /** The brief each worker run was given. */
  const briefs: string[] = []
  const runBatch = async (o: { jobs: { name: string }[]; onJobDone: string }) => {
    const ctx = JSON.parse(readFileSync(/--ctx '?([^' ]+)/.exec(o.onJobDone)![1]!, 'utf8'))
    const name = o.jobs[0]!.name
    briefs.push(readFileSync(ctx.jobs[name].promptFile, 'utf8'))
    const first = briefs.length === 1
    const settled = noCommitsResult(
      first
        ? { kind: 'blocked_lease', requestedPaths: [c.request] }
        : { kind: 'non_repro_or_fp_guard', summary: 'done' },
    )
    const logPath = join(root, `job-${briefs.length}.log`)
    const text = first ? `LEASE_WIDEN: ${c.request}` : 'done'
    writeFileSync(
      logPath,
      `[kovo-dispatch] RESULT b64=${Buffer.from(text).toString('base64')}\n` +
        `[kovo-dispatch] DONE status=clean exit=0 stream=${name}\n`,
    )
    writeFileSync(
      join(ctx.resultsDir, `${name}.json`),
      JSON.stringify({
        schema: JOB_DONE_RESULT_SCHEMA,
        stream: name,
        node: 'local',
        exit: settled.exit,
        detail: settled.detail,
        out: null,
        merge: null,
        worktree: null,
        handoffPath: null,
      }),
    )
    return { jobs: [{ name, exit: 0, node: 'local', logPath, tail: '', endedAt: 1 }] }
  }
  const argv = ['--stream', STREAM, '--prompt-file', promptFile, '--model', c.model]
  const code = await runKovoDispatch(argv, {
    env,
    cwd: repo,
    stdout: sink,
    stderr: sink,
    runBatch,
  })
  return { code, briefs, log: log.join('') }
}

const REFUSED = /LEASE_WIDEN_REFUSED job=feat-widen reason="widened brief fails the brief lint"/

test('codex: a brief the first dispatch exempted from the Claude-only rules gets its widened retry', async t => {
  const r = await dispatch(t, {
    model: 'sol',
    brief: CLAUDE_ONLY_WORDING,
    request: 'scripts/lib/b.mts',
  })
  assert.equal(r.briefs.length, 2, r.log)
  assert.match(r.briefs[1]!, /Lease-widened retry[\s\S]*`scripts\/lib\/b\.mts`/)
  assert.match(r.log, /LEASE_WIDEN_RETRY_DONE job=feat-widen/)
  assert.doesNotMatch(r.log, REFUSED)
})

test('Opus (clean twin): Claude-only wording is refused at first dispatch', async t => {
  const r = await dispatch(t, {
    model: 'opus',
    brief: CLAUDE_ONLY_WORDING,
    request: 'scripts/lib/b.mts',
  })
  assert.notEqual(r.code, 0, r.log)
  assert.equal(r.briefs.length, 0, r.log)
  assert.match(r.log, /real-advisory-id/)
})

// The requested path carries the wording, so only the widened brief trips the rule.
for (const c of [
  { name: 'Opus', model: 'opus', pool: [LOCAL] },
  { name: 'codex with an Opus spill', model: 'sol', pool: SPILL_POOL },
])
  test(`${c.name} (clean twin): a widened brief with Claude-only wording is refused at the retry`, async t => {
    const r = await dispatch(t, {
      model: c.model,
      pool: c.pool,
      brief: 'Rename the fixture, then run its test.',
      request: 'scripts/lib/CVE-2024-12345.mts',
    })
    assert.equal(r.briefs.length, 1, r.log)
    assert.match(r.log, REFUSED)
  })
