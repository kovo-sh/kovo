/**
 * QA dcbcc55e8 po10: pool-exec's remote run exits with the command's OWN status only when that status was read back
 * (POOL_EXEC_CMD_RC_MARKER); an ssh spawn error, ssh's own 255 or a stream that ends before the command reported is
 * INFRA_FAULT_EXIT (75), and `run-fast-tests --pool` folds a transport-only shard fault to 75, never a test failure 1.
 *
 * Real remote leg: git bundle + scp/ssh PATH-style shims run the real exec script under /bin/sh; only the lease
 * ledger (placement, host-load dependent) is stubbed.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { planReviewRoutes } from '../scripts/lib/opus-diff-review-remote.mts'
import type { ReviewRouteDeps } from '../scripts/lib/opus-diff-review-remote.mts'
import { classifyRemoteExecEnd, remoteExecEndExit } from '../scripts/lib/pool-exec-exit.mts'
import { runRemoteCommand } from '../scripts/lib/pool-exec-remote.mts'
import { runRemoteGate } from '../scripts/lib/pool-remote-gate.mts'
import { runRemoteJob } from '../scripts/lib/pool-remote-job.mts'
import type { spawnStreamingPromise } from '../scripts/lib/pool-remote-run.mts'
import { SSH_KEEPALIVE_OPTS } from '../scripts/lib/pool-remote-ship.mts'
// @ts-expect-error untyped .mjs CLI module
import { aggregateFastTestShards, runPoolExec } from '../scripts/pool-exec.mjs'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** Local repo + a clone as the fake node's checkout; `ssh` runs the script locally, `SHIM_FAULT` injects faults. */
function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pool-exec-exit-')))
  roots.push(root)
  const local = join(root, 'local')
  mkdirSync(local)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', local, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(local, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const remoteHome = join(root, 'remote-home')
  mkdirSync(remoteHome)
  execFileSync('git', ['clone', '-q', local, join(remoteHome, 'repo')])
  const bin = join(root, 'bin')
  mkdirSync(bin)
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const remoteEnv = `HOME=${JSON.stringify(remoteHome)} KOVO_TMPDIR=${JSON.stringify(join(remoteHome, 'rtmp'))}`
  writeFileSync(
    join(bin, 'ssh'),
    [
      '#!/usr/bin/env bash',
      // The exec stream's own ssh options, one per line.
      `case "$*" in *cmd_rc*) for a in "$@"; do [ "$a" = -- ] && break; echo "$a"; done >"${root}/stream-opts" ;; esac`,
      argLoop,
      'shift',
      // Only the exec stream (it carries cmd_rc) is faulted; preflight / cleanup ssh calls stay healthy.
      'case "$*" in *cmd_rc*) case "${SHIM_FAULT:-}" in',
      '  drop) echo "Connection reset by peer" >&2; exit 255 ;;',
      `  drop-after) ${remoteEnv} /bin/sh -c "$*"; exit 255 ;;`,
      'esac ;; esac',
      `${remoteEnv} exec /bin/sh -c "$*"`,
    ].join('\n'),
  )
  writeFileSync(join(bin, 'scp'), `#!/usr/bin/env bash\n${argLoop}\ncp "\${1#*:}" "\${2#*:}"\n`)
  chmodSync(join(bin, 'ssh'), 0o755)
  chmodSync(join(bin, 'scp'), 0o755)
  return { root, local, remoteHome, bin }
}

async function runRemote(f: ReturnType<typeof fixture>, cmd: string, fault = '') {
  let err = ''
  const env = {
    ...process.env,
    KOVO_SSH_BIN: join(f.bin, 'ssh'),
    KOVO_SCP_BIN: join(f.bin, 'scp'),
    KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
    SHIM_FAULT: fault,
  }
  const res = await runPoolExec(
    {
      job: 'generic',
      repoDir: f.local,
      remoteRepoDir: join(f.remoteHome, 'repo'),
      node: 'kovo-worker-1',
      shipDirty: false,
      env,
      stdout: { write: () => true },
      stderr: { write: (c: unknown) => ((err += String(c)), true) },
      deps: {
        acquireLease: async () => ({
          ok: true,
          leaseId: null,
          node: 'kovo-worker-1',
          host: 'kovo-worker-1',
          via: 'ledger',
        }),
        releaseLease: async () => ({ ok: true }),
        heartbeatLease: async () => ({ ok: true }),
      },
    },
    [cmd],
  )
  return { res, err }
}

describe('pool-exec remote exit: only a read-back command status is a verdict', () => {
  it("the command's own exits (1, 3, 255) pass through", async () => {
    const f = fixture()
    for (const code of [1, 3, 255]) {
      const { res, err } = await runRemote(f, `exit ${code}`)
      assert.equal(res.exitCode, code, err)
      assert.doesNotMatch(
        err,
        /__KOVO_POOL_EXEC_CMD_RC__/,
        'the marker is swallowed from the stream',
      )
    }
    assert.equal((await runRemote(f, 'true')).res.exitCode, 0)
  })

  it("ssh's own 255 before the command reported exits INFRA_FAULT_EXIT", async () => {
    const { res, err } = await runRemote(fixture(), 'true', 'drop')
    assert.equal(res.exitCode, INFRA_FAULT_EXIT, err)
    assert.equal(res.fallbackLocal, false)
    assert.match(err, /no verdict; exit 75/)
  })

  it('ssh 255 after the command reported 0 is no verdict either (never a pass, never a fail)', async () => {
    const { res, err } = await runRemote(fixture(), 'true', 'drop-after')
    assert.equal(res.exitCode, INFRA_FAULT_EXIT, err)
  })

  it('a setup fault under set -e (the bundle fetch fails) exits 75, not its own rc', async t => {
    if (process.getuid?.() === 0) return t.skip('root ignores the read-only object store')
    const f = fixture()
    execFileSync('git', [
      '-C',
      f.local,
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@t',
      'commit',
      '-q',
      '--allow-empty',
      '-m',
      'new',
    ])
    const objects = join(f.remoteHome, 'repo', '.git', 'objects')
    const dirs = execFileSync('find', [objects, '-type', 'd'], { encoding: 'utf8' })
      .trim()
      .split('\n')
    for (const d of dirs) chmodSync(d, 0o555)
    try {
      const { res, err } = await runRemote(f, 'true')
      assert.equal(res.exitCode, INFRA_FAULT_EXIT, err)
      assert.match(err, /before the command reported its status/)
    } finally {
      for (const d of dirs) chmodSync(d, 0o755)
    }
  })

  it('classifies a null ssh code and a mismatched rc as transport', () => {
    assert.equal(remoteExecEndExit(classifyRemoteExecEnd(null, null)), INFRA_FAULT_EXIT)
    assert.equal(remoteExecEndExit(classifyRemoteExecEnd(1, null)), INFRA_FAULT_EXIT)
    assert.equal(remoteExecEndExit(classifyRemoteExecEnd(75, 0)), INFRA_FAULT_EXIT)
    assert.equal(remoteExecEndExit(classifyRemoteExecEnd(2, 2)), 2)
  })
})

/** `opts` holds the shared keepalive pairs (`-o ServerAliveInterval=…`, `-o ServerAliveCountMax=…`). */
function assertKeepalive(opts: readonly string[], transport: string) {
  for (const opt of SSH_KEEPALIVE_OPTS.filter(o => o !== '-o')) {
    const at = opts.indexOf(opt)
    assert.ok(at > 0 && opts[at - 1] === '-o', `${transport}: ${opt} missing from ${opts}`)
  }
}

describe('a dead node ends a long ssh stream', () => {
  it('pool-exec streams over ssh keepalives; a quiet command still ends with its own exit', async () => {
    const f = fixture()
    const { res, err } = await runRemote(f, 'sleep 1; exit 3')
    assert.equal(res.exitCode, 3, err)
    const opts = readFileSync(join(f.root, 'stream-opts'), 'utf8').trim().split('\n')
    assertKeepalive(opts, 'pool-exec')
    assert.ok(opts.includes('BatchMode=yes'), 'the connect options stay')
  })

  it('every streaming ssh transport carries the same keepalives', async () => {
    const f = fixture()
    const host = 'kovo-worker-1'
    const sink = { write: () => true }
    const env = {
      ...process.env,
      KOVO_SSH_BIN: join(f.bin, 'ssh'),
      KOVO_SCP_BIN: join(f.bin, 'scp'),
      KOVO_COMPUTE_POOL: `local,${host}`,
    }
    const streamArgv = async (
      run: (deps: { spawnStreaming: typeof spawnStreamingPromise }) => Promise<unknown>,
    ) => {
      const calls: (readonly string[])[] = []
      await run({
        spawnStreaming: async (_cmd, args) => {
          calls.push(args)
          return { code: 255 }
        },
      })
      assert.equal(calls.length, 1, 'one stream per run')
      return calls[0] ?? []
    }
    const remoteRepoDir = join(f.remoteHome, 'repo')
    const io = { host, repoDir: f.local, remoteRepoDir, env, stdout: sink, stderr: sink }
    const sha = execFileSync('git', ['-C', f.local, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
    }).trim()
    const node = { name: host, host, layout: { repo: remoteRepoDir } }
    const plan = await planReviewRoutes(
      {
        env,
        claudeArgs: [],
        killSwitchEnv: {},
        reviewed: { repoDir: f.local, base: sha, sha },
      },
      {
        loadPool: () => [node],
        probe: async () => ({ nodes: [{ ...node, online: true, hasClaude: true }] }),
        select: () => ({ action: 'wait' }),
        authWarning: () => 'none',
        proxyCustody: () => ({ ok: false, reason: 'cyber-env-missing', detail: 'test' }),
      } as unknown as ReviewRouteDeps,
    )
    const review = plan.routes.find(r => r.kind === 'remote')
    const streams = {
      'pool-exec': await streamArgv(deps =>
        runRemoteCommand({
          ...io,
          jobKind: 'generic',
          commandArgs: ['true'],
          shipDirty: false,
          sshTimeoutMs: 5000,
          deps,
        }),
      ),
      'remote-exec': await streamArgv(deps => runRemoteJob({ ...io, cmd: 'true', deps })),
      'remote-gate': await streamArgv(deps => runRemoteGate({ ...io, sha, gateCmd: 'true', deps })),
      'remote review': review?.args ?? [],
    }
    for (const [transport, argv] of Object.entries(streams)) {
      assertKeepalive(argv.slice(0, argv.indexOf('--')), transport)
    }
  })
})

describe('run-fast-tests --pool aggregation', () => {
  const report = (extra = {}) =>
    JSON.stringify({
      ok: true,
      passedFiles: 1,
      files: [{ file: 'a.test.ts' }],
      failedFiles: [],
      ...extra,
    })
  it('a transport-faulted remote shard with no failing test folds to 75', () => {
    const agg = aggregateFastTestShards(
      { exitCode: 0, stdout: report() },
      { exitCode: INFRA_FAULT_EXIT, stdout: '' },
      { expectedFiles: ['a.test.ts'] },
    )
    assert.equal(agg.ok, false)
    assert.equal(agg.exitCode, INFRA_FAULT_EXIT)
  })
  it('a real failing test stays exit 1 even beside a faulted shard', () => {
    const failed = { ok: false, failedFiles: [{ file: 'a.test.ts', fail: 1 }] }
    const agg = aggregateFastTestShards(
      { exitCode: 1, stdout: report(failed) },
      { exitCode: INFRA_FAULT_EXIT, stdout: '' },
    )
    assert.equal(agg.exitCode, 1)
  })
  it('all green is 0', () => {
    const agg = aggregateFastTestShards(
      { exitCode: 0, stdout: report() },
      { exitCode: 0, stdout: report({ files: [] }) },
    )
    assert.equal(agg.exitCode, 0)
  })
})
