/**
 * Post-start node loss (Fleet Split Phase 0, fleet-p0-preemption-retry). A remote job whose ssh stream exits 255
 * AFTER the job launched used to surface as a plain job failure (exit 255). Now the node is re-probed: an unreachable
 * node is `node_lost` (INFRA_FAULT_EXIT = 75) and run-batch retries the job ONCE on a healthy headless sibling; a
 * reachable node leaves the job's own exit standing, and non-255 exits are never re-attributed.
 *
 * Real-process: runBatch spawns the real `pool-scheduler.mjs remote-exec` against PATH-style ssh / scp shims that run
 * each node's remote shell locally (one fake home per node); a "preempted" node runs the job, then drops the
 * connection (ssh 255) and refuses every later ssh.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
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

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(ROOT, rel)).href)) as Record<string, any>
const launch = await load('scripts/lib/remote-job-launch.mts')
const verdict = await load('scripts/lib/merge-infra-verdict.mts')
const batch = await load('scripts/run-batch.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix: string): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

const WORKERS = ['kovo-worker-1', 'kovo-worker-2'] as const
type Worker = (typeof WORKERS)[number]

/** Local repo + one clone per fake node at <home>/guardian-lab/repo. */
function fleet() {
  const root = tmp('kovo-preempt-')
  const local = join(root, 'local')
  mkdirSync(local)
  git(local, 'init', '-q', '-b', 'main')
  git(local, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(local, 'base.txt'), 'v1\n')
  git(local, 'add', 'base.txt')
  git(local, 'commit', '-q', '-m', 'init')
  const homes = Object.fromEntries(
    WORKERS.map(w => {
      const home = join(root, `home-${w}`)
      mkdirSync(join(home, 'guardian-lab'), { recursive: true })
      execFileSync('git', ['clone', '-q', local, join(home, 'guardian-lab', 'repo')])
      return [w, home]
    }),
  ) as Record<Worker, string>
  return { root, local, homes }
}

/**
 * ssh / scp shims. `preempt` hosts run the launched job, then drop the connection (exit 255) and refuse every later
 * ssh (the re-probe included). Each job launch (the bootstrap reading job.sh) appends its host to `launches`.
 */
function shims(root: string, homes: Record<Worker, string>, preempt: readonly Worker[]) {
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const launches = join(root, 'launches')
  const homeCase = WORKERS.map(w => `  ${w}) H=${JSON.stringify(homes[w])} ;;`).join('\n')
  writeFileSync(
    join(bin, 'ssh'),
    `#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done
HOST="$1"; shift
SCRIPT="$*"
case "$HOST" in
${homeCase}
  *) echo "ssh: unknown host $HOST" >&2; exit 255 ;;
esac
if [ -e ${JSON.stringify(root)}/"$HOST".lost ]; then echo "ssh: connect to host $HOST port 22: No route to host" >&2; exit 255; fi
case "$SCRIPT" in *job.sh*) echo "$HOST" >> ${JSON.stringify(launches)} ;; esac
case " ${preempt.join(' ')} " in *" $HOST "*)
  case "$SCRIPT" in *job.sh*)
    HOME="$H" /bin/sh -c "$SCRIPT"
    touch ${JSON.stringify(root)}/"$HOST".lost
    echo "Connection to $HOST closed by remote host." >&2
    exit 255 ;;
  esac ;;
esac
HOME="$H" exec /bin/sh -c "$SCRIPT"
`,
  )
  writeFileSync(
    join(bin, 'scp'),
    `#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; -q) shift ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done
cp "\${1#*:}" "\${2#*:}"
`,
  )
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  const launched = () =>
    existsSync(launches) ? readFileSync(launches, 'utf8').split('\n').filter(Boolean) : []
  return { ssh: join(bin, 'ssh'), scp: join(bin, 'scp'), launched }
}

const GB = 1024 * 1024
const registry = [
  { name: 'local', local: true, interactive: true },
  ...WORKERS.map(w => ({ name: w, host: w, local: false, interactive: false })),
]
/** Idle probe: kovo-worker-1 has the most headroom (placed first), kovo-worker-2 next, a busy local last. */
const probePool = async (nodes: Array<{ name: string }>) => {
  const base = {
    online: true,
    nproc: 32,
    memTotalKb: 92 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
  }
  const all = [
    { ...registry[0], ...base, load1: 28, load5: 28, memAvailKb: 20 * GB },
    { ...registry[1], ...base, load1: 0.5, load5: 0.5, memAvailKb: 85 * GB },
    { ...registry[2], ...base, load1: 4, load5: 4, memAvailKb: 70 * GB },
  ]
  return { probedAt: Date.now(), nodes: all.filter(n => nodes.some(x => x.name === n.name)) }
}

async function run(preempt: readonly Worker[], cmd: string) {
  const { root, local, homes } = fleet()
  const sh = shims(root, homes, preempt)
  const err: string[] = []
  const job = {
    name: 'cw',
    cmd,
    kind: 'coding-worker',
    repoDir: local,
    remoteBranch: 'agents/preempt-1',
  }
  const r = await batch.runBatch(
    {
      jobs: [{ ...job, remoteRepoDir: '~/guardian-lab/repo' }],
      maxParallel: Infinity,
      logDir: join(root, 'logs'),
      pool: 'auto',
    },
    {
      env: { ...process.env, CI: 'true', KOVO_SSH_BIN: sh.ssh, KOVO_SCP_BIN: sh.scp },
      stdout: { write: () => true },
      stderr: { write: (s: string | Buffer) => err.push(String(s)) },
      poolNodes: registry,
      probePool,
      poolPollMs: 20,
    },
  )
  const log = readFileSync(r.jobs[0].logPath, 'utf8')
  return { r, job: r.jobs[0], err: err.join(''), log, launched: sh.launched() }
}

describe('attributePostStartExit: only a post-start ssh 255 on an unreachable node is node_lost', () => {
  const ran = (code: number | null) => ({ code, stdout: '', stderr: '' })
  it('ssh 255 after start + failed re-probe -> node_lost with INFRA_FAULT_EXIT = 75', async () => {
    const lost = await launch.attributePostStartExit(ran(255), true, 'kovo-worker-1', async () => ({
      code: 255,
      error: 'exit_255',
    }))
    assert.equal(lost.kind, 'node_lost')
    assert.equal(lost.exitCode, verdict.INFRA_FAULT_EXIT)
    assert.equal(lost.exitCode, 75)
    assert.match(lost.detail, /kovo-worker-1 unreachable on re-probe \(exit_255\)/)
    const timedOut = await launch.attributePostStartExit(
      ran(255),
      true,
      'kovo-worker-1',
      async () => ({ code: null, error: 'timeout' }),
    )
    assert.equal(timedOut.kind, 'node_lost')
  })
  it('a reachable node keeps the job its own 255; non-255 exits and unstarted runs are never probed', async () => {
    assert.deepEqual(
      await launch.attributePostStartExit(ran(255), true, 'h', async () => ({ code: 0 })),
      { kind: 'job_exit' },
    )
    assert.deepEqual(
      await launch.attributePostStartExit(ran(255), true, 'h', async () => ({ code: 1 })),
      { kind: 'job_exit' },
    )
    let probes = 0
    const probe = async () => (probes++, { code: 255 })
    for (const code of [0, 1, 2, 124, 143]) {
      assert.deepEqual(
        await launch.attributePostStartExit(ran(code), true, 'h', probe),
        { kind: 'job_exit' },
        `exit ${code}`,
      )
    }
    assert.deepEqual(await launch.attributePostStartExit(ran(255), false, 'h', probe), {
      kind: 'job_exit',
    })
    assert.equal(probes, 0)
  })
})

describe('run-batch -> pool-scheduler remote-exec: node_lost retries once on a healthy headless sibling', () => {
  it('ssh 255 on a preempted node -> exit 75 node_lost, node cooled down, job reruns and passes on the sibling', async () => {
    const { r, job, err, log, launched } = await run(
      ['kovo-worker-1'],
      'echo "ran-on-$KOVO_POOL_NODE"',
    )
    assert.equal(r.exitCode, 0, `${err}\n${log}`)
    assert.deepEqual(launched, ['kovo-worker-1', 'kovo-worker-2'])
    assert.equal(
      job.node,
      'kovo-worker-2',
      'the retry goes to the headless sibling, never the busy interactive local',
    )
    assert.match(
      log,
      /REMOTE_NODE_LOST host=kovo-worker-1 exit=75 detail="ssh exit 255 after job start/,
    )
    assert.match(err, /REMOTE_RETRY_SIBLING job=cw from=kovo-worker-1 to=kovo-worker-2/)
    assert.doesNotMatch(err, /REMOTE_FALLBACK_LOCAL/)
    assert.match(log, /ran-on-kovo-worker-2/)
  })

  it('a second node loss on the sibling ends the job with exit 75 (one retry, no loop, no local fallback)', async () => {
    const { r, job, err, log, launched } = await run(['kovo-worker-1', 'kovo-worker-2'], 'echo ran')
    assert.equal(r.exitCode, 75, `${err}\n${log}`)
    assert.equal(job.exit, 75)
    assert.deepEqual(launched, ['kovo-worker-1', 'kovo-worker-2'])
    assert.equal(err.match(/REMOTE_RETRY_SIBLING/g)?.length, 1)
    assert.equal(log.match(/REMOTE_NODE_LOST/g)?.length, 2)
    assert.doesNotMatch(err, /REMOTE_FALLBACK_LOCAL/)
  })

  for (const code of [1, 2, 255]) {
    it(`a reachable node's own exit ${code} stays a real job failure (no node_lost, no retry)`, async () => {
      const { r, job, err, log, launched } = await run([], `echo boom; exit ${code}`)
      assert.equal(job.exit, code, `${err}\n${log}`)
      assert.equal(r.exitCode, code)
      assert.deepEqual(launched, ['kovo-worker-1'])
      assert.equal(job.node, 'kovo-worker-1')
      assert.doesNotMatch(log, /REMOTE_NODE_LOST/)
      assert.doesNotMatch(err, /REMOTE_RETRY_SIBLING|REMOTE_FALLBACK_LOCAL/)
    })
  }
})
