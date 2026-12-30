/**
 * `KOVO_POOL_OFF=1` never re-opens a host whose registry parks `local` (host-parked.mts, the one place): there every
 * tool would crash on its missing packages, and the crash would be read as a red check of the branch.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { runPinnedDeliverableCheck } from '../scripts/lib/host-deliverable-gate.mts'
import { hostParked, registryParked } from '../scripts/lib/host-parked.mts'
import { jobDoneHeavyRunner } from '../scripts/lib/job-done-offload.mts'
import { runKernelCheck } from '../scripts/lib/kernel-check-offload.mts'
import { defaultGit } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { runLandingChecks } from '../scripts/lib/merge-batch-landing.mts'
import { wallClock } from '../scripts/lib/post-job-placement.mts'

const ROOT = resolve(import.meta.dirname, '..')
const root = realpathSync(mkdtempSync(join(tmpdir(), 'pool-off-parked-')))
after(() => rmSync(root, { recursive: true, force: true }))
const PARKED = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] })
const OPEN = JSON.stringify({ nodes: ['local', 'n1'] })
const envOf = (pool: string): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_COMPUTE_POOL: pool,
    KOVO_POOL_OFF: '1',
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: root,
  }
  for (const k of ['NODE_TEST_CONTEXT', 'KOVO_POOL_REMOTE', 'KOVO_ALLOW_LOCAL_HEAVY']) delete env[k]
  return env
}
const repo = join(root, 'repo')
mkdirSync(join(repo, 'node_modules'), { recursive: true })
const git = (...args: string[]) =>
  execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
git('init', '-q', '-b', 'main')
writeFileSync(join(repo, 'a.txt'), 'a\n')
git('add', '-A')
git('commit', '-qm', 'base')
const sha = git('rev-parse', 'HEAD')

/** A scheduler that places every command on `n1`, where it passes. */
function pool() {
  const ran: string[] = []
  const scheduler = (args: readonly string[]) => {
    if (args[0] === 'pick')
      return { status: 0, stdout: '{"action":"place","node":"n1","host":"n1"}', stderr: '' }
    if (args[0] === 'remote-exec') ran.push(args[args.indexOf('--base-ref') + 1]!)
    const frame = `KOVO_POST_JOB_STDOUT_B64 ${Buffer.from('ok').toString('base64')}\n`
    return { status: 0, stdout: '{}', stderr: frame }
  }
  return { ran, scheduler }
}

test('the one place: parked stays parked, open stays open', () => {
  assert.equal(registryParked(envOf(PARKED)).kind, 'parked')
  assert.equal(hostParked(envOf(PARKED)).kind, 'parked')
  assert.equal(hostParked({ ...envOf(PARKED), KOVO_ALLOW_LOCAL_HEAVY: '1' }).kind, 'open')
  assert.equal(registryParked(envOf(OPEN)).kind, 'open')
  assert.equal(registryParked(envOf('{"nodes":')).kind, 'unreadable')
})

test('a heavy script refuses to start on a parked host', () => {
  const guard = join(ROOT, 'scripts/lib/forbid-local-heavy.mts')
  const run = (env: NodeJS.ProcessEnv) =>
    spawnSync(process.execPath, [guard, 'worker-gate.sh'], { env, encoding: 'utf8' })
  const parked = run(envOf(PARKED))
  assert.equal(parked.status, 75, parked.stderr)
  assert.match(parked.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=worker-gate\.sh/)
  assert.equal(run(envOf(OPEN)).status, 0)
})

test('a kernel check of a parked host runs on a pool node, committed or not', t => {
  const at = (env: NodeJS.ProcessEnv, p: ReturnType<typeof pool>) =>
    runKernelCheck({
      label: 'kernel-check',
      cwd: repo,
      local: [process.execPath, 'x.mts'],
      remote: ['x.mts'],
      checker: 'worktree',
      pinLocal: null,
      stateFile: null,
      timeoutMs: 1_000,
      clock: wallClock,
      env,
      runLocal: () => ({ status: 1, stdout: '', stderr: 'no packages here' }),
      scheduler: p.scheduler,
      say: () => {},
    })
  const p = pool()
  const clean = at(envOf(PARKED), p)
  assert.equal(clean.where, 'remote', JSON.stringify(clean))
  assert.deepEqual(p.ran, [sha])
  writeFileSync(join(repo, 'a.txt'), 'edited\n')
  t.after(() => git('checkout', '-q', '--', 'a.txt'))
  assert.equal(at(envOf(PARKED), p).where, 'remote')
  assert.equal(p.ran.length, 2)
  assert.notEqual(p.ran[1], sha, 'the uncommitted edit is shipped')
  assert.equal(at(envOf(OPEN), p).where, 'local')
})

test('the deliverable check of a parked host runs on a pool node', () => {
  const p = pool()
  const manifest = { must_exist: [], must_not_exist: [], exit_commands: [] }
  const run = runPinnedDeliverableCheck(
    { sha, base: sha, stream: 's', manifest: manifest as never },
    {
      repoRoot: repo,
      env: envOf(PARKED),
      git: defaultGit,
      say: () => {},
      runHeavy: jobDoneHeavyRunner(p.scheduler),
    },
  )
  assert.equal('status' in run && run.status, 0, JSON.stringify(run))
  assert.equal(p.ran.length, 1)
})

test('the early Layer 1 of a landing leaves a parked host that still has packages', async t => {
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const shim = '#!/bin/sh\necho "UNAVAILABLE local_disabled=$LOCAL_GATE_DISABLED"\nexit 75\n'
  writeFileSync(join(bin, 'bash'), shim, { mode: 0o755 })
  const saved = { ...process.env }
  t.after(() => {
    process.env = saved
  })
  const land = async (registry: string) => {
    process.env = { ...envOf(registry), PATH: `${bin}:${saved.PATH}` }
    const req = { repo, baseSha: sha, tipSha: sha, refs: ['agents/s'], integration: false }
    const got = await runLandingChecks({ ...req, stateDir: join(root, 'state'), stop: null })
    return got.reason
  }
  assert.match(await land(PARKED), /local_disabled=1/)
  assert.match(await land(OPEN), /local_disabled=0/)
})
