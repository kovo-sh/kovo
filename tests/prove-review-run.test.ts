/**
 * `node scripts/prove-review.mts` as its own process: the real dispatcher ships the job over a stand-in `ssh` to a clone
 * that is the worker, and the real proof runs go the same way. Only the worker's own program is a stand-in.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ProveReviewResult } from '../scripts/lib/prove-review.mts'
import { IDLE_PROBE } from './helpers/pool-probe-fixture.ts'
import { PROOF, regression, scenario } from './helpers/prove-review-rig.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const CLI = resolve(import.meta.dirname, '../scripts/prove-review.mts')
const FINDING = regression('<proof>')

/** In place of `kovo-dispatch.mjs worker-exec` in the worker's checkout: reads the brief's job, commits and answers. */
const WORKER = `
import { execFileSync } from 'node:child_process'
import { appendFileSync, existsSync, writeFileSync } from 'node:fs'
const git = (...a) => execFileSync('git', a, { encoding: 'utf8' }).trim()
const mode = process.env.STAND_IN_WORKER
const stream = process.argv[process.argv.indexOf('--stream') + 1]
if (mode === 'hang') {
  writeFileSync(process.env.STAND_IN_STARTED, '')
  await new Promise(r => setTimeout(r, 60_000))
}
if (mode === 'fail') {
  console.log('[kovo-dispatch] DONE exit=1')
  process.exit(1)
}
const proof = 'tests/' + stream + '-size.test.mjs'
const findings = mode === 'nothing' ? [] : [{ ...${JSON.stringify(FINDING)}, proofFile: proof }]
if (findings.length) {
  // Both commits came along, although the change is on no branch the worker knows.
  for (const sha of process.env.STAND_IN_COMMITS.split(' ')) git('cat-file', '-e', sha + '^{commit}')
  execFileSync('mkdir', ['-p', 'tests'])
  writeFileSync(proof, ${JSON.stringify(PROOF)})
  if (mode === 'production') appendFileSync('src/size.mjs', '// x\\n')
  git('add', 'tests', 'src')
  git('commit', '-qm', 'proofs')
}
const fence = '\`'.repeat(3)
const answer = fence + 'json\\n' + JSON.stringify({ review: stream, findings }) + '\\n' + fence + '\\nNON_REPRO: no bug proven\\n'
console.log('[kovo-dispatch] RESULT b64=' + Buffer.from(answer).toString('base64'))
console.log('[kovo-dispatch] DONE exit=0')
`

function rig(t: TestContext) {
  const f = scenario(t, { 'scripts/kovo-dispatch.mjs': WORKER })
  const script = (name: string, body: string) => {
    const path = join(f.dir, name)
    writeFileSync(path, `#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\n${body}\n`)
    chmodSync(path, 0o755)
    return path
  }
  const node = join(f.dir, 'node')
  // A worker that has main only.
  f.git('clone', '-q', '--single-branch', '--no-local', f.repo, node)
  mkdirSync(join(node, 'node_modules'))
  const started = join(f.dir, 'started')
  const env = (mode: string) => ({
    ...f.env,
    KOVO_WORKTREES_DIR: join(f.dir, 'worktrees'),
    KOVO_POOL_LEASES_PATH: join(f.dir, 'leases.json'),
    KOVO_TSC_CACHE_FILE: join(f.dir, 'no-seed'),
    KOVO_STRICT_CACHE_FILE: join(f.dir, 'no-strict-seed'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: 'w1', repoDir: node },
      ],
    }),
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify({ w1: IDLE_PROBE }),
    KOVO_SSH_BIN: script('ssh', 'shift 2\nexec sh -c "$*"'),
    KOVO_SCP_BIN: script('scp', 'shift\nexec cp "${1#w1:}" "${2#w1:}"'),
    STAND_IN_WORKER: mode,
    STAND_IN_STARTED: started,
    STAND_IN_COMMITS: `${f.base} ${f.head}`,
  })
  const proofs = join(f.dir, 'proofs')
  const argv = [CLI, '--base', 'main', '--head', 'change', '--proofs', proofs]
  const start = (mode: string) =>
    startForTest(t, process.execPath, argv, { cwd: f.repo, env: env(mode) })
  const run = (mode: string, ...args: string[]) =>
    spawnAsync(t, process.execPath, [...argv, ...args], {
      ...{ cwd: f.repo, env: env(mode), signal: t.signal },
    })
  const json = async (mode: string) => {
    const { status, stdout, stderr } = await run(mode, '--json')
    assert.notEqual(stdout, '', stderr)
    return { code: status, err: stderr, result: JSON.parse(stdout) as ProveReviewResult }
  }
  return { ...f, start, run, json, started, proofs, refs: f.git('for-each-ref') }
}

// Each case has its own repository, worker and state, so they share nothing.
describe('real process', { concurrency: 3 }, () => {
  test('one job, its proof run at both commits, and nothing left behind', async t => {
    const f = rig(t)
    const { code, err, result } = await f.json('bug')
    assert.equal(result.kind, 'proven', `${JSON.stringify(result)}\n${err}`)
    assert.equal(code, 1)
    assert.deepEqual([result.base, result.head, result.dropped], [f.base, f.head, 0])
    assert.equal(readFileSync(result.bugs[0]!.proof, 'utf8'), PROOF)
    assert.equal(f.git('for-each-ref'), f.refs, 'no branch and no ref is left')
    assert.equal(f.git('worktree', 'list').split('\n').length, 1)
  })

  test('a merge train far over its wait target does not park the review', async t => {
    const f = rig(t)
    const enqueuedAt = new Date(Date.now() - 50 * 60_000).toISOString()
    const entries = [{ branch: 'agents/old', state: 'queued', enqueuedAt }]
    const queue = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries }
    writeFileSync(join(f.env.KOVO_STATE_DIR!, 'merge-train-queue.json'), JSON.stringify(queue))
    const { status, stderr } = await f.run('nothing')
    assert.equal(status, 0, stderr)
    const ledger = readFileSync(join(f.env.KOVO_STATE_DIR!, 'dispatch-backpressure.jsonl'), 'utf8')
    const rows = ledger.trim().split('\n')
    assert.deepEqual(
      rows.map(r => JSON.parse(r) as { kind: string; why?: unknown }).map(r => [r.kind, r.why]),
      [['admit', { kind: 'exempt', reason: 'proof_only' }]],
    )
  })

  test('a review that finds nothing is clean, though its job committed nothing', async t => {
    const f = rig(t)
    const { status, stdout, stderr } = await f.run('nothing')
    assert.equal(status, 0, stderr)
    assert.match(stdout, /^CLEAN .*: no bug proven; 0 claim\(s\) dropped/)
    assert.equal(f.git('for-each-ref'), f.refs)
  })

  test('a worker that fails is no verdict', async t => {
    const f = rig(t)
    const { code, err, result } = await f.json('fail')
    assert.equal(result.kind, 'error', err)
    assert.deepEqual([code, result.fault], [75, 'no_verdict'])
    assert.match(result.message, /gave no answer/)
  })

  test('a job that edits production code is refused', async t => {
    const f = rig(t)
    const { code, err, result } = await f.json('production')
    assert.equal(result.kind, 'error', err)
    assert.deepEqual([code, result.fault], [75, 'refused_proof'])
    assert.match(result.message, /src\/size\.mjs/)
    assert.equal(existsSync(f.proofs), false)
  })

  test('SIGTERM ends the job and says so', async t => {
    const f = rig(t)
    const { child, output } = f.start('hang')
    const closed = once(child, 'close')
    while (!existsSync(f.started) && child.exitCode === null)
      await new Promise(r => setTimeout(r, 25))
    child.kill('SIGTERM')
    assert.deepEqual(await closed, [75, null], output())
    assert.match(output(), /^ERROR no_verdict: stopped by SIGTERM/m)
    assert.equal(f.git('for-each-ref', 'refs/kovo'), '')
  })

  test('wrong flags are a usage error', async t => {
    const f = scenario(t)
    for (const args of [[], ['--base', 'main'], ['--base', 'main', '--head', 'change', '--fast']]) {
      const opts = { cwd: f.repo, env: f.env, signal: t.signal }
      const { status, stderr } = await spawnAsync(t, process.execPath, [CLI, ...args], opts)
      assert.equal(status, 2, stderr)
      assert.match(stderr, /usage: node scripts\/prove-review\.mts/)
    }
  })
})
