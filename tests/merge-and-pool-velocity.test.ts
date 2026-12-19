/**
 * Merge & pool scheduler wall-clock leaks, each driven through the real code path:
 *
 *  - run-batch `placePending` backfill (REAL scripts/run-batch.mjs process, `ssh` shim as the only stub): a
 *    remote-eligible job queued behind a local-only job that is blocked by a foreign live lease starts at once
 *    on the remote node (POOL_BACKFILL) instead of head-of-line stalling; the blocked head job keeps its
 *    reservation on `local` and starts the moment that lease's owner exits (never starved).
 *  - post-job cooldown lease: a settled `teardown` promise (or `releaseCooldown`) clears the lease in < 100ms
 *    instead of idling out the crash-backstop TTL.
 *  - merge-stream warm-slot reset: `reset_worktree` keeps a real build/ whose stamp is valid for the reset SHA
 *    and wipes stale / unstamped / UI-input-invalidated bundles; `stamp_gate_build` stamps a gate-built bundle.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (rel: string) => pathToFileURL(join(REPO_ROOT, 'scripts', rel)).href
const helpers = await import(lib('lib/kovo-dispatch-helpers.mjs'))
const leases = await import(lib('lib/pool-leases.mjs'))
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const MERGE_STREAM = join(REPO_ROOT, 'scripts', 'merge-stream.sh')
const REMOTE = 'box-t'
const GB_KB = 1024 * 1024
// `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm`: a 16-core headless node with headroom.
const RECOVERED = `9.4 9.4 16 ${64 * GB_KB} ${32 * GB_KB} 1 0 0`

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}

describe('run-batch placePending backfill (real process)', () => {
  it('admits a remote-eligible job behind a blocked local-only head job, then the head job once unblocked', async () => {
    const dir = tempDir('kovo-pool-backfill-')
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const ssh = join(bin, 'ssh')
    writeFileSync(ssh, `#!/bin/sh\necho "${RECOVERED}"\n`)
    chmodSync(ssh, 0o755)
    // A live foreign lease owner we can kill: its oversized lease saturates `local` until the owner exits.
    const owner = spawn('sleep', ['30'], { stdio: 'ignore' })
    const now = Date.now()
    const foreign = {
      id: 'pl-foreign-local-hog',
      pid: owner.pid,
      caller: 'kovo-dispatch:other-stream',
      node: 'local',
      jobKind: 'worker-gate', // not Claude-billed: its full cost counts (a just-started lease at launch weight)
      cores: 4096,
      ramGb: 4096,
      containers: 0,
      startedAt: now,
      renewedAt: now,
      ttlMs: 60 * 60_000,
      expiresAt: now + 60 * 60_000,
    }
    writeFileSync(
      join(dir, 'pool-leases.json'),
      JSON.stringify({ version: 2, leases: [foreign], lastPlacedAt: {} }),
    )
    const markHead = join(dir, 'head-started')
    const markSmall = join(dir, 'small-started')
    const stamp = (p: string) => `node -e "process.stdout.write(String(Date.now()))" > "${p}"`
    const jobsFile = join(dir, 'jobs.json')
    writeFileSync(
      jobsFile,
      JSON.stringify([
        { name: 'local-head', cmd: stamp(markHead) },
        { name: 'small-remote', cmd: 'false', remoteCmd: stamp(markSmall) },
      ]),
    )
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
    Object.assign(env, {
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      KOVO_SSH_BIN: ssh,
      KOVO_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
      KOVO_COMPUTE_POOL: JSON.stringify(['local', { name: REMOTE, host: REMOTE }]),
      KOVO_POOL_OFF: '',
      CI: '',
    })
    const t0 = Date.now()
    const child = spawn(
      process.execPath,
      [
        RUN_BATCH,
        '--pool',
        'auto',
        '--pool-poll-sec',
        '1',
        '--jobs-file',
        jobsFile,
        '--log-dir',
        join(dir, 'logs'),
      ],
      { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    const killer = setTimeout(() => child.kill('SIGKILL'), 10_000)
    let stderr = ''
    let stdout = ''
    child.stdout.on('data', c => (stdout += c))
    let onErr = () => {}
    child.stderr.on('data', c => {
      stderr += c
      onErr()
    })
    const done = new Promise<number | null>(r => child.on('close', code => r(code)))
    try {
      await new Promise<void>((r, j) => {
        onErr = () => {
          if (/POOL_BACKFILL job=small-remote/.test(stderr) && /POOL_WAIT /.test(stderr)) r()
        }
        child.on('close', () =>
          j(new Error(`run-batch exited before backfill:\n${stderr}\n${stdout}`)),
        )
        onErr()
      })
      assert.match(
        stderr,
        new RegExp(`POOL_BACKFILL job=small-remote node=${REMOTE} behind=local-head`),
      )
      assert.match(stderr, /POOL_WAIT reason=\w+/)
      for (let i = 0; i < 40 && !existsSync(markSmall); i++)
        await new Promise(r => setTimeout(r, 25))
      assert.ok(
        Number(readFileSync(markSmall, 'utf8')) - t0 < 2500,
        'small job admitted without a poll stall',
      )
      assert.equal(existsSync(markHead), false, 'local head job still held while local is leased')
      owner.kill('SIGKILL') // the foreign lease's owner exits: its lease is pruned on the next placement read
      assert.equal(await done, 0, stderr)
      assert.ok(
        existsSync(markHead),
        'the reserved head job ran once local freed up (no starvation)',
      )
    } finally {
      clearTimeout(killer)
      owner.kill('SIGKILL')
      child.kill('SIGKILL')
    }
  })
})

describe('post-job cooldown lease: event-driven release', () => {
  it('drops the lease < 100ms after teardown settles (TTL is only the crash backstop)', async () => {
    const store = leases.createMemoryLeaseStore()
    let finishTeardown = () => {}
    const teardown = new Promise<void>(r => (finishTeardown = r))
    const lease = helpers.recordCooldownLease({
      node: 'kovo-worker-2',
      jobKind: 'coding-worker',
      store,
      teardown,
    })
    assert.ok(lease, 'cooldown lease recorded')
    assert.equal(lease.ttlMs, helpers.POST_JOB_COOLDOWN_MS)
    assert.equal(leases.readLeaseSnapshot({ store }).leases.length, 1, 'held while teardown runs')
    const t0 = performance.now()
    finishTeardown()
    // A lease that is never released spins until the node:test timeout; the 100ms release latency is a perf budget.
    while (leases.readLeaseSnapshot({ store }).leases.length > 0)
      await new Promise(r => setImmediate(r))
    const releasedMs = performance.now() - t0
    checkPerfBudget({
      file: import.meta.filename,
      name: 'cooldown-lease-release',
      ms: releasedMs,
      budgetMs: 100,
    })
  })

  it('a failed teardown still releases; releaseCooldown is idempotent', async () => {
    const store = leases.createMemoryLeaseStore()
    const teardown = Promise.reject(new Error('pull-back failed'))
    const lease = helpers.recordCooldownLease({
      node: 'kovo-worker-1',
      jobKind: 'coding-worker',
      store,
      teardown,
    })
    await new Promise(r => setImmediate(r))
    assert.equal(leases.readLeaseSnapshot({ store }).leases.length, 0)
    assert.equal(helpers.releaseCooldown(lease, { store }), false, 'already released')
    const held = helpers.recordCooldownLease({
      node: 'kovo-worker-1',
      jobKind: 'coding-worker',
      store,
    })
    assert.equal(helpers.releaseCooldown(held, { store }), true)
    assert.equal(leases.readLeaseSnapshot({ store }).leases.length, 0)
    assert.equal(helpers.releaseCooldown(null, { store }), false)
  })
})

describe('merge-stream warm-slot build preservation', () => {
  /** Source only the named merge-stream.sh functions/vars (verbatim) into a bash harness. */
  function harness(repo: string, body: string) {
    const src = readFileSync(MERGE_STREAM, 'utf8')
    const fn = (name: string) => {
      const m = new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}\\n`, 'm').exec(src)
      assert.ok(m, `merge-stream.sh defines ${name}()`)
      return m[0]
    }
    const v = (name: string) => {
      const m = new RegExp(`^${name}=.*$`, 'm').exec(src)
      assert.ok(m, `merge-stream.sh defines ${name}`)
      return m[0]
    }
    const script = [
      'set -euo pipefail',
      `REPO_ROOT=${JSON.stringify(repo)}`,
      `WORKTREE_DIR=${JSON.stringify(repo)}`,
      `SCRIPT_DIR=${JSON.stringify(dirname(MERGE_STREAM))}`,
      v('BUILD_INPUT_RE'),
      v('BUILD_STAMP_NAME'),
      'link_node_modules() { :; }',
      ...[
        'diff_touches_build_input',
        'slot_is_clean',
        'build_stamp_matches',
        'reset_worktree',
        'stamp_gate_build',
      ].map(fn),
      body,
    ].join('\n')
    return execFileSync('bash', ['-c', script], { cwd: repo, encoding: 'utf8' }).trim()
  }

  it('keeps a stamped build/ valid for the reset SHA and wipes stale, unstamped, or UI-invalidated ones', () => {
    const repo = tempDir('kovo-slot-build-')
    const git = (...a: string[]) => execFileSync('git', a, { cwd: repo, encoding: 'utf8' }).trim()
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 't@example.invalid')
    git('config', 'user.name', 't')
    writeFileSync(join(repo, '.gitignore'), '/build/\n/.kovo/\n')
    mkdirSync(join(repo, 'scripts'))
    writeFileSync(join(repo, 'scripts/x.mjs'), 'x\n')
    git('add', '.')
    git('commit', '-qm', 'base')
    const base = git('rev-parse', 'HEAD')
    writeFileSync(join(repo, 'scripts/x.mjs'), 'y\n')
    git('commit', '-qam', 'server-only change')
    const srv = git('rev-parse', 'HEAD')
    mkdirSync(join(repo, 'src/components'), { recursive: true })
    writeFileSync(join(repo, 'src/components/a.tsx'), 'a\n')
    git('add', '.')
    git('commit', '-qm', 'ui change')
    const ui = git('rev-parse', 'HEAD')

    const build = (stamp: string | null) => {
      rmSync(join(repo, 'build'), { recursive: true, force: true })
      mkdirSync(join(repo, 'build/server'), { recursive: true })
      mkdirSync(join(repo, 'build/client'))
      writeFileSync(join(repo, 'build/server/server.js'), '//\n')
      if (stamp !== null) writeFileSync(join(repo, 'build/.kovo-build-sha'), `${stamp}\n`)
    }
    const resetKeeps = (sha: string) =>
      harness(
        repo,
        `reset_worktree "$WORKTREE_DIR" ${sha} && [[ -d build ]] && echo kept || echo wiped`,
      )

    build(base)
    assert.equal(resetKeeps(base), 'kept', 'stamp == reset SHA')
    build(base)
    assert.equal(resetKeeps(srv), 'kept', 'ancestor stamp, no build inputs changed since')
    build(base)
    assert.equal(resetKeeps(ui), 'wiped', 'UI input changed since the stamp')
    build(srv)
    assert.equal(resetKeeps(base), 'wiped', 'stamp from a non-ancestor commit')
    build(null)
    assert.equal(resetKeeps(base), 'wiped', 'unstamped bundle')

    // A gate-built (unstamped) bundle is stamped after PASS; an existing stamp is never overwritten.
    build(null)
    assert.equal(harness(repo, `stamp_gate_build ${srv}; head -n1 build/.kovo-build-sha`), srv)
    assert.equal(harness(repo, `stamp_gate_build ${base}; head -n1 build/.kovo-build-sha`), srv)
  })

  it('wires deferral: the default worker-gate owns a needed build; custom gates and Layer-1 still pre-build', () => {
    const src = readFileSync(MERGE_STREAM, 'utf8')
    assert.match(src, /\[\[ "\$GATE_CMD" == "\$DEFAULT_GATE_CMD" \]\] \|\| defer=0/)
    assert.match(
      src,
      /early_layer1_wanted "\$WORKTREE_DIR" "\$BASE_SHA" "\$MERGED_SHA" [^\n]*&& defer_build=0/,
    )
    assert.match(src, /prepare_build "\$CUR_BASE" "\$BUILT_TIP" 1\n/)
    assert.equal(src.match(/^\s+stamp_gate_build "\$(MERGED_SHA|BUILT_TIP)"$/gm)?.length, 2)
  })
})
