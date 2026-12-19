/**
 * scripts/merge-queue-daemon.mjs lifecycle suite: real daemon processes over a temp git repo + temp state dir.
 *
 * Consolidates four former files; each lives in its own `describe` block with its original cases and assertions:
 *   - tests/merge-queue-daemon-dropped-ticket-parked.test.ts: a dropped merge-train ticket parks its branch at ANY
 *     head, so the legacy `--once` discovery pass never re-merges it. Every drop path (operator `drop`, re-slice
 *     retirement) settles the ticket `superseded` + DROPPED; the parked predicate is merge-status isParkedTicket
 *     (state AND status). Fake merge command that logs its argv.
 *   - tests/merge-queue-daemon-queue-only-drain.test.ts: `--drain` / `--daemon` consume ONLY merge-train queue
 *     tickets: local `agents/*` branches are never discovered or enqueued, and parked (`failed` DROPPED) tickets are
 *     never re-armed. Stub merge-batch gate (KOVO_MERGE_BATCH_GATE_CMD).
 *   - tests/merge-queue-daemon-sigterm.test.ts: a double SIGTERM stops the merge process group, including a
 *     TERM-ignoring grandchild.
 *   - tests/merge-queue-daemon-startup-config-failure.test.ts: a standing-consumer startup config error exits
 *     non-zero on its own and releases the standing-consumer record.
 *
 * Every long-lived daemon is spawned through `spawnDisposable`, so its process group is torn down by `t.after`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolveKovoStateDir } from '../scripts/lib/kovo-state-dir.mts'
import { standingConsumerPath } from '../scripts/lib/merge-train-standing-consumer.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

// ---------------------------------------------------------------------------------------------------------------
// Shared fixture helpers
// ---------------------------------------------------------------------------------------------------------------

const SCRIPTS = fileURLToPath(new URL('../scripts/', import.meta.url))
const DAEMON = join(SCRIPTS, 'merge-queue-daemon.mjs')
const QUEUE_SCRIPT = join(SCRIPTS, 'lib/merge-train-queue.mjs')
const q = await import(pathToFileURL(QUEUE_SCRIPT).href)
const { isParkedTicket } = await import(pathToFileURL(join(SCRIPTS, 'lib/merge-status.mts')).href)

type Env = Record<string, string | undefined>
type Git = (args: readonly string[], input?: string) => string
type Ticket = { branch: string; sha: string; state: string; status: string | null }

/** The host env minus every key matching `strip` (default: all KOVO_/GIT_ knobs), so the fixture env is the config. */
function hermeticEnv(strip: RegExp = /^(?:_?KOVO_|GIT_)/): Env {
  return Object.fromEntries(Object.entries(process.env).filter(([key]) => !strip.test(key)))
}

/** OS temp dir: a killed run must never leave an untracked fixture inside the checkout. */
function tempRoot(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix))
}

function removeTree(dir: string): () => void {
  return () => rmSync(dir, { recursive: true, force: true })
}

/** Hermetic git identity + no global/system git config. */
function gitIdentity(name: string): Env {
  return {
    GIT_AUTHOR_NAME: name,
    GIT_AUTHOR_EMAIL: `${name}@test.local`,
    GIT_COMMITTER_NAME: name,
    GIT_COMMITTER_EMAIL: `${name}@test.local`,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
}

/** Daemon state paths: state dirs (`stateDir` may be a host-record-seeded `state`), scratch tmp, pool leases. */
function daemonPaths(root: string, state: string, stateDir: string = state): Env {
  return {
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
  }
}

/** Local merge-train consumer: stub batch gate, no push / farm sync / remote gate / coalesce / Opus review. */
function localTrainEnv(gateCmd: string): Env {
  return {
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_MERGE_BATCH_GATE_CMD: gateCmd,
    KOVO_MERGE_REMOTE_GATE: 'local',
    KOVO_MERGE_COALESCE_MS: '0',
    KOVO_NO_OPUS_REVIEW: '1',
  }
}

function gitIn(repo: string, env: Env): Git {
  return (args, input) => {
    const r = spawnSync('git', args, { cwd: repo, env, input, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
}

/** `main` = one commit carrying a minimal kernel manifest, checked out in `repo`; returns its sha. */
function seedManifestMain(repo: string, git: Git): string {
  git(['init', '-q', '-b', 'main'])
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts/kernel-manifest.json'),
    JSON.stringify({ version: 1, files: ['src/k.ts'] }),
  )
  git(['add', '-A'])
  const base = git(['commit-tree', git(['write-tree']), '-m', 'base'])
  git(['update-ref', 'refs/heads/main', base])
  git(['reset', '-q', '--hard', 'main'])
  return base
}

// Readiness waits are event-driven, never wall-clock deadlines: startup is CPU-bound (node + git + merge-batch +
// bash) and stretches under gate concurrency. A hang fails on the test timeout; an early daemon exit fails fast.
async function waitFor(condition: () => boolean, failFast: () => string | null) {
  while (!condition()) {
    const reason = failFast()
    if (reason !== null) assert.fail(reason)
    await delay(10)
  }
}

function procStat(pid: number) {
  try {
    return readFileSync(`/proc/${pid}/stat`, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return ''
    throw err
  }
}

/** True when /proc/<pid>/status shows SIGTERM (bit 15) in the given disposition mask (SigCgt / SigIgn). */
function termDisposition(pid: number, field: 'SigCgt' | 'SigIgn') {
  let status: string
  try {
    status = readFileSync(`/proc/${pid}/status`, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
  const line = status.split('\n').find(l => l.startsWith(`${field}:`))
  return (
    line !== undefined && (BigInt(`0x${line.slice(field.length + 1).trim()}`) & (1n << 14n)) !== 0n
  )
}

function running(pid: number) {
  const stat = procStat(pid)
  return stat !== '' && stat[stat.lastIndexOf(')') + 2] !== 'Z'
}

// ---------------------------------------------------------------------------------------------------------------
// Former tests/merge-queue-daemon-dropped-ticket-parked.test.ts
// ---------------------------------------------------------------------------------------------------------------

function droppedFixture(t: TestContext) {
  const root = tempRoot('kovo-dropped-parked-')
  t.after(removeTree(root))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  const env: Env = { ...hermeticEnv(), ...gitIdentity('parked'), ...daemonPaths(root, state) }
  const git = gitIn(repo, env)
  git(['init', '-q', '-b', 'main'])
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'base'])
  git(['checkout', '-q', '--detach', 'main'])
  const commitOn = (branch: string, file: string) => {
    git(['checkout', '-q', '-B', branch])
    writeFileSync(join(repo, file), `${file}\n`)
    git(['add', file])
    git(['commit', '-q', '-m', file])
    const sha = git(['rev-parse', 'HEAD'])
    git(['checkout', '-q', '--detach', 'main'])
    return sha
  }
  const calls = join(root, 'calls.log')
  const merge = join(root, 'merge.sh')
  writeFileSync(
    merge,
    `#!/usr/bin/env bash\necho "$*" >> ${JSON.stringify(calls)}\necho TRAIN_MERGED= TRAIN_FAILED=\n`,
  )
  chmodSync(merge, 0o755)
  const runOnce = () =>
    spawnSync(process.execPath, [DAEMON, '--once', '--json', '--merge-cmd', `bash ${merge}`], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
  const trains = () => (existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n') : [])
  return { file: join(state, 'merge-train-queue.json'), commitOn, once: runOnce, trains }
}

describe('merge-queue-daemon: dropped ticket stays parked', () => {
  test('a dropped (superseded DROPPED) ticket parks its branch: a moved head is never re-merged by discovery', t => {
    const f = droppedFixture(t)
    const first = f.commitOn('agents/dropped', 'dropped-1.txt')
    q.enqueueBranch({ branch: 'agents/dropped', sha: first }, { file: f.file })
    assert.equal(q.dropBranch('agents/dropped', 'operator: not landing this', f.file), 1)
    const ticket = q
      .readQueue(f.file)
      .entries.find((e: { branch: string }) => e.branch === 'agents/dropped')
    assert.deepEqual([ticket.state, ticket.status], ['superseded', 'DROPPED'])
    assert.equal(isParkedTicket(ticket), true)
    f.commitOn('agents/dropped', 'dropped-2.txt') // the head moves after the drop
    f.commitOn('agents/fresh', 'fresh.txt') // control: an unticketed ready branch still trains

    const r = f.once()
    assert.ok(r.status === 0 || r.status === 1, `${r.stdout}\n${r.stderr}`)
    const trains = f.trains()
    assert.equal(trains.length, 1, `exactly one train call:\n${trains.join('\n')}\n${r.stderr}`)
    assert.match(trains[0], /--train agents\/fresh(?: |$)/)
    assert.doesNotMatch(
      trains[0],
      /agents\/dropped/,
      'a dropped branch must stay parked at its new head',
    )
  })

  test('isParkedTicket is state AND status: queued / landed tickets and non-parked statuses never park', () => {
    const parked = (state: string, status: string | null) => isParkedTicket({ state, status })
    for (const status of [
      'DROPPED',
      'HELD_DECISION',
      'CONFLICT_DEFERRED',
      'BLOCKED_KERNEL_REVIEW',
    ]) {
      assert.equal(parked('failed', status), true, status)
      assert.equal(parked('superseded', status), true, status)
      assert.equal(parked('queued', status), false, status)
      assert.equal(parked('landed', status), false, status)
    }
    assert.equal(
      parked('failed', 'GATE_FAILED'),
      false,
      'a repairable gate failure re-enters on a new head',
    )
    assert.equal(parked('superseded', 'SUPERSEDED'), false)
    assert.equal(parked('failed', null), false)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Former tests/merge-queue-daemon-queue-only-drain.test.ts
// ---------------------------------------------------------------------------------------------------------------

function queueOnlyFixture(t: TestContext) {
  const root = tempRoot('kovo-queue-only-')
  t.after(removeTree(root))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  const env: Env = {
    ...hermeticEnv(),
    GIT_DIR: join(repo, '.git'),
    GIT_WORK_TREE: repo,
    ...gitIdentity('queue-only'),
    ...daemonPaths(root, state),
    ...localTrainEnv(`echo gate >> ${JSON.stringify(join(root, 'gates'))}`),
  }
  // GIT_DIR / GIT_WORK_TREE isolate only the fixture's own git calls; the daemon resolves the repo from cwd.
  const daemonEnv = { ...env, GIT_DIR: undefined, GIT_WORK_TREE: undefined }
  const git = gitIn(repo, env)
  const base = seedManifestMain(repo, git)
  const queueFile = join(state, 'merge-train-queue.json')
  const heads: Record<string, string> = {}
  for (const name of ['a', 'b', 'c', 'held']) {
    git(['read-tree', base])
    const blob = git(['hash-object', '-w', '--stdin'], `export const ${name} = 1\n`)
    git(['update-index', '--add', '--cacheinfo', `100644,${blob},src/waves/${name}.ts`])
    heads[name] = git(['commit-tree', git(['write-tree']), '-p', base, '-m', name])
    git(['update-ref', `refs/heads/agents/${name}`, heads[name]])
  }
  git(['read-tree', base])
  const enqueue = (name: string) =>
    q.enqueueBranch(
      { branch: `agents/${name}`, sha: heads[name], skipPreflightReview: true },
      { file: queueFile },
    )
  // A ticket parked by a human decision: failed + DROPPED on an OLDER main, so a discovery re-enqueue would re-arm it.
  enqueue('held')
  const queue = JSON.parse(readFileSync(queueFile, 'utf8'))
  Object.assign(queue.entries[0], {
    state: 'failed',
    status: 'DROPPED',
    reason: 'operator drop',
    failedMainSha: 'f'.repeat(40),
  })
  writeFileSync(queueFile, `${JSON.stringify(queue, null, 2)}\n`)
  const tickets = (): Ticket[] => q.readQueue(queueFile).entries
  const landed = (name: string) =>
    spawnSync('git', ['merge-base', '--is-ancestor', `agents/${name}`, 'main'], { cwd: repo, env })
      .status === 0
  return {
    root,
    repo,
    daemonEnv,
    enqueue,
    tickets,
    landed,
    held: () => tickets().find(e => e.branch === 'agents/held'),
  }
}

describe('merge-queue-daemon: queue-only drain', () => {
  test('--drain lands exactly the queued ticket; never enqueues local agents/* branches or re-arms a DROPPED ticket', t => {
    const f = queueOnlyFixture(t)
    const heldBefore = f.held()
    f.enqueue('a')
    const r = spawnSync(process.execPath, [DAEMON, '--drain', '--json'], {
      cwd: f.repo,
      env: f.daemonEnv,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const summary = JSON.parse(r.stdout.trim().split('\n').pop()!)
    assert.equal(summary.status, 'DRAINED', r.stdout)
    assert.deepEqual(
      summary.cycles.map((c: { dequeued: number; merged: string[] }) => [c.dequeued, c.merged]),
      [[1, ['agents/a']]],
    )
    assert.deepEqual(
      f
        .tickets()
        .map(e => e.branch)
        .sort(),
      ['agents/a', 'agents/held'],
      'queue gained no entries',
    )
    assert.deepEqual(f.held(), heldBefore, 'the DROPPED ticket is untouched')
    assert.ok(f.landed('a'))
    for (const b of ['b', 'c', 'held']) assert.ok(!f.landed(b), `${b} was never merged`)
    assert.equal(readFileSync(join(f.root, 'gates'), 'utf8'), 'gate\n')
  })

  test('--daemon wakes on a ticket appended after start, lands only it, and exits 0 on SIGTERM', async t => {
    const f = queueOnlyFixture(t)
    const heldBefore = f.held()
    // A huge interval: only the queue-file watcher can wake the consumer inside the test budget.
    // Own process group, killed by t.after even if an assertion fails first.
    const { child: d } = spawnDisposable(
      t,
      process.execPath,
      [DAEMON, '--daemon', '--interval', '3600', '--json'],
      {
        cwd: f.repo,
        env: f.daemonEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let out = ''
    let err = ''
    d.stdout!.on('data', (c: Buffer) => (out += c))
    d.stderr!.on('data', (c: Buffer) => (err += c))
    const closed = new Promise<number | null>(r => d.on('close', r))
    for (let i = 0; i < 200 && !err.includes('daemon started'); i++) await delay(10)
    assert.match(err, /daemon started \(queued-only/)
    assert.deepEqual(
      f.tickets().map(e => e.branch),
      ['agents/held'],
      'startup discovered nothing',
    )

    f.enqueue('c')
    for (let i = 0; i < 400 && !out.includes('"status"'); i++) await delay(10)
    const summary = JSON.parse(out.trim().split('\n').pop()!)
    assert.equal(summary.status, 'DRAINED', `${out}\n${err}`)
    assert.deepEqual(
      summary.cycles.map((c: { merged: string[] }) => c.merged),
      [['agents/c']],
    )
    assert.ok(f.landed('c'))
    for (const b of ['a', 'b', 'held']) assert.ok(!f.landed(b), `${b} was never merged`)
    assert.deepEqual(
      f
        .tickets()
        .map(e => e.branch)
        .sort(),
      ['agents/c', 'agents/held'],
    )
    assert.deepEqual(f.held(), heldBefore, 'the DROPPED ticket is untouched')

    d.kill('SIGTERM')
    assert.equal(await closed, 0, err)
    assert.match(err, /daemon stopped/)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Former tests/merge-queue-daemon-sigterm.test.ts
// ---------------------------------------------------------------------------------------------------------------

describe('merge-queue-daemon: SIGTERM', () => {
  test(
    'double SIGTERM stops the merge process group, including a TERM-ignoring grandchild',
    { timeout: 30_000 },
    async t => {
      // Registered first so it runs first: reap the gate's grandchildren, then remove the fixture.
      let pids: number[] = []
      const repo = tempRoot('kovo-queue-sigterm-')
      t.after(() => {
        for (const pid of pids) {
          if (running(pid)) process.kill(pid, 'SIGKILL')
        }
        removeTree(repo)()
      })
      const env = hermeticEnv()
      const fixtureGit = gitIn(repo, env)
      const git: Git = args =>
        fixtureGit(['-c', 'user.name=Gate fixture', '-c', 'user.email=gate@example.com', ...args])
      const base = seedManifestMain(repo, git)
      const gateSha = git(['commit-tree', git(['write-tree']), '-p', base, '-m', 'gate'])
      git(['update-ref', 'refs/heads/agents/gate', gateSha])
      const state = join(repo, 'state')
      const pidFile = join(repo, 'gate.pids')
      const termFile = join(repo, 'gate.term')
      writeFileSync(
        join(repo, 'gate.sh'),
        `#!/usr/bin/env bash
( trap 'printf TERM > ${JSON.stringify(termFile)}; exit 0' TERM; sleep 30 & wait ) &
normal=$!
( trap '' TERM; exec sleep 30 ) &
printf '%s %s\n' "$normal" "$!" > ${JSON.stringify(pidFile)}
wait
`,
      )
      const daemonEnv: Env = {
        ...env,
        ...daemonPaths(repo, state, seedThisHostTrainRecord(state)),
        ...localTrainEnv(`bash ${JSON.stringify(join(repo, 'gate.sh'))}`),
      }
      // The daemon consumes queue tickets only: ticket the branch whose merge-batch gate is the TERM-ignoring tree.
      execFileSync(
        process.execPath,
        [QUEUE_SCRIPT, 'enqueue', '--branch', 'agents/gate', '--skip-preflight-review'],
        {
          cwd: repo,
          env: daemonEnv,
        },
      )

      // spawnDisposable: own process group, torn down (TERM, grace, KILL) by t.after even if an assertion fails.
      const { child: daemon } = spawnDisposable(t, process.execPath, [DAEMON, '--daemon'], {
        cwd: repo,
        env: daemonEnv,
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      const closed = once(daemon, 'close')
      let stderr = ''
      daemon.stderr!.setEncoding('utf8').on('data', (chunk: string) => {
        stderr += chunk
      })
      let exited: unknown = null
      void closed.then(code => {
        exited = code
      })
      const daemonAlive = () =>
        exited === null ? null : `daemon exited early ${JSON.stringify(exited)}\n${stderr}`
      await waitFor(
        () => existsSync(pidFile) && readFileSync(pidFile, 'utf8').endsWith('\n'),
        daemonAlive,
      )
      pids = readFileSync(pidFile, 'utf8').trim().split(' ').map(Number)
      assert.equal(pids.length, 2)
      const [normal, stubborn] = pids
      // Signal only once both dispositions are installed: the TERM trap is caught, the exec'd sleep ignores TERM.
      await waitFor(
        () =>
          termDisposition(normal, 'SigCgt') &&
          procStat(stubborn).includes('(sleep)') &&
          termDisposition(stubborn, 'SigIgn'),
        daemonAlive,
      )

      daemon.kill('SIGTERM')
      await waitFor(() => stderr.includes('finishing the current cycle'), daemonAlive)
      assert.ok(pids.every(running), 'the first signal lets the gate continue')
      assert.ok(!existsSync(termFile), 'the first signal never reaches the merge process group')
      daemon.kill('SIGTERM')
      // The daemon may now exit on its own once the group is gone, so these waits have no fail-fast.
      const keepWaiting = () => null
      // Structural proofs, not timing: only a group SIGTERM writes termFile (SIGKILL cannot run the trap), and only
      // the SIGKILL escalation can stop the TERM-ignoring grandchild.
      await waitFor(() => existsSync(termFile), keepWaiting)
      await waitFor(() => !running(normal) && !running(stubborn), keepWaiting)
      assert.deepEqual(await closed, [0, null], stderr)
      assert.match(stderr, /daemon stopped/)
    },
  )
})

// ---------------------------------------------------------------------------------------------------------------
// Former tests/merge-queue-daemon-startup-config-failure.test.ts
// ---------------------------------------------------------------------------------------------------------------

// A startup config error in the standing consumer (malformed KOVO_MERGE_COALESCE_MS, no --coalesce-ms) must fail
// the process: it exits non-zero on its own, leaves no standing-consumer liveness record behind, and never sits
// alive with signal handlers that swallow SIGTERM.
describe('merge-queue-daemon: startup config failure', () => {
  test(
    'daemon startup with a malformed coalesce window exits and releases the standing-consumer record',
    { timeout: 15_000 },
    async t => {
      const repo = tempRoot('kovo-queue-startup-cfg-')
      const env = hermeticEnv(/^(?:_?KOVO_|GIT_|NODE_TEST_CONTEXT$)/)
      gitIn(repo, env)(['init', '-q', '-b', 'main'])
      const state = join(repo, 'state')
      const daemonEnv: Env = {
        ...env,
        ...daemonPaths(repo, state),
        KOVO_MERGE_AUTO_PUSH: '0',
        KOVO_MERGE_REMOTE_GATE: 'local',
        KOVO_MERGE_COALESCE_MS: '15s',
        KOVO_NO_OPUS_REVIEW: '1',
      }
      const standingFile = standingConsumerPath(resolveKovoStateDir(daemonEnv))
      // spawnDisposable binds the daemon's process-group teardown to t.after (it runs before the rmSync below).
      const { child: daemon } = spawnDisposable(t, process.execPath, [DAEMON, '--daemon'], {
        cwd: repo,
        env: daemonEnv,
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      let exited: [number | null, NodeJS.Signals | null] | null = null
      const closed = once(daemon, 'close').then(r => {
        exited = r as [number | null, NodeJS.Signals | null]
        return exited
      })
      t.after(removeTree(repo))
      let stderr = ''
      assert.ok(daemon.stderr, 'stdio[2] is piped')
      daemon.stderr.setEncoding('utf8').on('data', chunk => {
        stderr += chunk
      })
      // Event-driven: wait for the startup failure to surface (fatal line) or the process to end.
      while (exited === null && !/KOVO_MERGE_COALESCE_MS must be/.test(stderr)) await delay(10)
      assert.match(stderr, /KOVO_MERGE_COALESCE_MS must be a non-negative number/, stderr)

      // Grace period for a process whose only remaining work is teardown.
      await Promise.race([closed, delay(1500)])
      const selfExit = exited
      const standingLeft = existsSync(standingFile)
      let afterTerm = exited
      if (exited === null) {
        daemon.kill('SIGTERM')
        await Promise.race([closed, delay(1000)])
        afterTerm = exited
      }
      assert.deepEqual(
        {
          exitedOnItsOwn: selfExit !== null,
          exitCode: selfExit?.[0] ?? null,
          standingRecordLeft: standingLeft,
          sigtermStops: afterTerm !== null,
        },
        { exitedOnItsOwn: true, exitCode: 1, standingRecordLeft: false, sigtermStops: true },
        stderr,
      )
    },
  )
})
