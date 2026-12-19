/**
 * R305-GEMINI-SPILLOVER Neon Reviewer sessions of `scripts/kernel-redblue-loop.mjs`
 * (scripts/lib/kernel-redblue-reviewer-launch.mts):
 *   - the real loop process plans a `gemini-4-neon-high` reviewer as the AgY review CLI pinned to its AgY node, the
 *     Author stays the regular Opus dispatch-worker, and Opus Cyber is never the automatic route;
 *   - a Neon reviewer without a node, or on the coordinator's `local`, is a usage error; unplaced it fails closed;
 *   - pool-placed (kernel-post-review-pool-session.mts over the fake pool scheduler), the pick is pinned to that node
 *     (`--node-name`) and the node runs `dispatch-agy.mts review --model neon --expected-model gemini-4-neon-high`;
 *   - an Opus reviewer session's typed 503 outage comes back as `opusOutage` (kernel-review-route.mts records it).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { runPooledRedblue } from '../scripts/lib/kernel-post-review-pool-session.mts'
import { schedulerPool } from '../scripts/lib/post-land-pool-verifier.mts'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-redblue-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const NEON = 'gemini-4-neon-high'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext, standIn: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-neon-reviewer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(wt, 'tests'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(wt, 'tests/kernel-property-fn-fp-fuzzer.test.ts'), '')
  writeFileSync(join(wt, 'kernel.txt'), 'v0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(wt, 'kernel.txt'), 'v1\n')
  git('commit', '-q', '-am', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  const bin = join(dir, 'stand-in.mjs')
  writeFileSync(bin, standIn.replaceAll('__ARGV__', join(dir, 'argv.json')))
  const env = {
    ...GIT_ENV,
    HOME: dir,
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    KOVO_REDBLUE_DISPATCH_BIN: bin,
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
  }
  const argv = (...extra: string[]) => [
    ...['--worktree', wt, '--base', base, '--bypass-id', 'k-neon-fp', '--max-rounds', '1'],
    ...['--max-fuzz-fixes', '0', '--fuzz-attested', head, '--log-dir', join(dir, 'logs'), ...extra],
  ]
  const loop = (...extra: string[]) =>
    spawnSync(process.execPath, [LOOP, ...argv(...extra)], { cwd: wt, encoding: 'utf8', env })
  // The scheduler children inherit this process's env (schedulerPool): point the fake's log at this test's dir.
  const prior = process.env.KOVO_FAKE_POOL_LOG
  process.env.KOVO_FAKE_POOL_LOG = env.KOVO_FAKE_POOL_LOG
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_FAKE_POOL_LOG
    else process.env.KOVO_FAKE_POOL_LOG = prior
  })
  const pool = { ...schedulerPool(wt, FAKE_POOL), env }
  const picks = () =>
    readFileSync(env.KOVO_FAKE_POOL_LOG, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => JSON.parse(l) as string[])
      .filter(a => a[0] === 'pick')
  const argvSeen = () =>
    existsSync(join(dir, 'argv.json'))
      ? (JSON.parse(readFileSync(join(dir, 'argv.json'), 'utf8')) as string[])
      : null
  return { dir, env, argv, loop, pool, picks, argvSeen }
}

/** Records its argv, then answers REJECTED (no reviewer commit needed for the routing assertions). */
const RECORDING = `
import { writeFileSync } from 'node:fs'
writeFileSync('__ARGV__', JSON.stringify(process.argv.slice(2)))
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'REJECTED', findings: [] }))
`

test('the real loop plans a Neon reviewer as the AgY review CLI pinned to its node; the Author stays Opus', t => {
  const { loop } = setup(t, RECORDING)
  const r = loop('--reviewer-model', NEON, '--reviewer-node', 'node-b', '--dry-run')
  assert.equal(r.status, 0, r.stderr)
  const plan = JSON.parse(r.stdout)
  assert.deepEqual(plan.dispatchRoute, {
    kind: 'neon',
    placement: { kind: 'agy_node', node: 'node-b' },
  })
  assert.deepEqual(plan.reviewer.args.slice(1, 6), [
    'review',
    '--model',
    'neon',
    '--expected-model',
    NEON,
  ])
  assert.deepEqual(plan.author.placement, { kind: 'pool' })
  assert.deepEqual(plan.author.args.slice(1, 5), ['--tier', 'standard', '--mode', 'implement'])
  const opus = JSON.parse(loop('--dry-run').stdout)
  assert.equal(opus.dispatchRoute.kind, 'opus')
  assert.equal(opus.reviewer.args.includes('opus-cyber'), false)
})

test('a Neon reviewer needs a non-coordinator node, and never runs unplaced on this host', t => {
  const { loop, argvSeen } = setup(t, RECORDING)
  const noNode = loop('--reviewer-model', NEON)
  assert.equal(noNode.status, 2)
  assert.match(noNode.stderr, /needs --reviewer-node/)
  const local = loop('--reviewer-model', NEON, '--reviewer-node', 'local')
  assert.equal(local.status, 2)
  assert.match(local.stderr, /local is the coordinator/)
  const unplaced = loop('--reviewer-model', NEON, '--reviewer-node', 'node-b')
  assert.equal(unplaced.status, 1, unplaced.stderr)
  assert.match(
    unplaced.stdout,
    /DONE status=error .*\n.*pinned to AgY node node-b needs pool placement/,
  )
  assert.equal(argvSeen(), null, 'no reviewer session may start on the dispatcher host')
})

test('pool-placed: the pick is pinned to the Neon node and the node runs the AgY review CLI', async t => {
  const { argv, env, pool, picks, argvSeen } = setup(t, RECORDING)
  const lines: string[] = []
  const res = await runPooledRedblue({
    argv: argv('--reviewer-model', NEON, '--reviewer-node', 'node-b'),
    env,
    pool,
    say: l => void lines.push(l),
  })
  assert.equal(res.transportFault, null, lines.join('\n'))
  assert.equal(res.opusOutage, null)
  assert.equal(res.status, 'exhausted')
  const [pick] = picks()
  assert.deepEqual(pick!.slice(pick!.indexOf('--node-name'), pick!.indexOf('--node-name') + 2), [
    '--node-name',
    'node-b',
  ])
  assert.deepEqual(argvSeen()!.slice(0, 5), ['review', '--model', 'neon', '--expected-model', NEON])
  assert.ok(
    lines.some(l => /R305_POOL_REVIEW_SESSION role=reviewer reviewer=neon node=node-b/.test(l)),
    lines.join('\n'),
  )
})

test('pool-placed Opus reviewer: a typed 503 outage comes back as opusOutage', async t => {
  const outage = `
process.stdout.write('API Error: 503 {"type":"error","error":{"type":"pinned_account_unavailable"}}\\n')
process.exitCode = 1
`
  const { argv, env, pool, picks } = setup(t, outage)
  const lines: string[] = []
  const res = await runPooledRedblue({ argv: argv(), env, pool, say: l => void lines.push(l) })
  assert.equal(res.opusOutage, 'http=503 type=pinned_account_unavailable', lines.join('\n'))
  assert.equal(picks()[0]!.includes('--node-name'), false)
  assert.ok(lines.some(l => l.includes('R305_OPUS_REVIEWER_OUTAGE role=reviewer')))
})
