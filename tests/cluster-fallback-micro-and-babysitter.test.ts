/**
 * Rung-1 (<5s per case) real-process / loopback guards for the cluster-fallback, codex, micro-runner, babysitter,
 * pool-join and ex5 failure classes:
 *  1. `pool-exec --node auto` falling back from an unreachable remote releases that node's lease and runs `local`
 *     under a forced local lease (shared `scripts/lib/pool-lease-rehome.mts` with run-batch REMOTE_FALLBACK_LOCAL).
 *  2. A codex worker whose prompt hit EPIPE on stdin fails closed (`codex-stdin:<code>`) and is never host-committed,
 *     even when the binary exits 0 with an agent message.
 *  3. The micro sweep scores the twin's host-persisted count only (`confirm_count_mismatch` = engine vs persisted);
 *     a twin that throws after confirming is a fail-closed engine-error cell, never a completed clean twin.
 *  4. `KOVO_RUN_TAG` reaches the remote-exec job environment (so the babysitter's tag-scoped sweep matches remote
 *     cells), and run-babysitter resolves `--nodes` through the compute-pool config to ssh hosts (unknown -> exit 2).
 *  5. `sync-warm-farm.sh --checks-only` runs the node checks without any sync verdict (pool-join step 4).
 *  6. ex5's guarded sibling `POST /api/documents/protected` satisfies the `missing_authentication` non-public
 *     premise: `vuln` confirms, `clean` stays `0` FP.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { once } from 'node:events'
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
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { rehomeLeaseToLocal } from '../scripts/lib/pool-lease-rehome.mts'
import {
  CONFIRM_COUNT_MISMATCH,
  formatMicroDone,
  microDoneRecord,
  runMicroSweep,
  type MicroTwinResult,
  type MicroTwinRunner,
} from '../scripts/run-micro-exercises.ts'
import { ex5UnauthUploadAndRbacTwin } from './fixtures/micro-exercises/ex5-unauth-upload-and-rbac-twin.ts'
import {
  assertPairedTpZeroFp,
  createRefProofHarness,
} from './fixtures/micro-exercises/ref-proof-helpers.ts'
import type { ExerciseMode } from './fixtures/micro-exercises/types.ts'
import { probeFixture, IDLE_PROBE, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const script = (rel: string): string => join(REPO_ROOT, 'scripts', rel)
const { runCodexWorker } = (await import(pathToFileURL(script('lib/dispatch-codex.mjs')).href)) as {
  runCodexWorker: (o: Record<string, unknown>) => Promise<{ exitCode: number; reason: string }>
}

const roots: string[] = []
after(async () => {
  await Promise.all([...liveChildren].map(teardownGroup))
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** Real-process spawns run in their own process group (`detached`) so teardown reaps grandchildren too. */
const liveChildren = new Set<ChildProcess>()
const SPAWN_BOUND_MS = 30_000
const KILL_GRACE_MS = 2_000

function signalGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.pid === undefined) return
  try {
    process.kill(-child.pid, signal)
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e
  }
}

/** SIGTERM the child's process group, then SIGKILL whatever survives the grace window. */
async function teardownGroup(child: ChildProcess): Promise<void> {
  if (child.exitCode === null && child.signalCode === null) {
    signalGroup(child, 'SIGTERM')
    let grace: NodeJS.Timeout | undefined
    await Promise.race([
      once(child, 'exit'),
      new Promise(r => {
        grace = setTimeout(r, KILL_GRACE_MS)
      }),
    ])
    clearTimeout(grace)
  }
  signalGroup(child, 'SIGKILL')
}

/** Track a child until it closes and bound it: past `SPAWN_BOUND_MS` its whole process group is torn down. */
function boundChild(child: ChildProcess, onTimeout: () => void): void {
  liveChildren.add(child)
  const bound = setTimeout(() => {
    onTimeout()
    void teardownGroup(child)
  }, SPAWN_BOUND_MS)
  child.on('close', () => {
    clearTimeout(bound)
    liveChildren.delete(child)
  })
}
const tmp = (prefix = 'kovo-cluster-fallback-'): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const writeExec = (path: string, body: string): string => {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
  return path
}
const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()
const initRepo = (dir: string): string => {
  mkdirSync(dir, { recursive: true })
  git(dir, 'init', '-q', '-b', 'main')
  git(dir, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(dir, 'README.md'), 'x\n')
  git(dir, 'add', '-A')
  git(dir, 'commit', '-q', '-m', 'init')
  return git(dir, 'rev-parse', 'HEAD')
}

/** Child env without the test runner's markers (they disable the file lease ledger) or a pinned pool. */
function cleanEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, CI: '', ...extra }
  for (const k of ['NODE_TEST_CONTEXT', 'KOVO_POOL_OFF', 'KOVO_POOL_LEASES_OFF', 'KOVO_RUN_TAG'])
    if (!(k in extra)) delete env[k]
  return env
}

const SSH_ARG_LOOP =
  'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'

describe('1. remote -> local lease re-home', () => {
  it('releases before placing (sync ledger and async daemon client alike)', async () => {
    const order: string[] = []
    const sync = rehomeLeaseToLocal({
      localDisabled: false,
      release: () => void order.push('release'),
      placeLocal: () => (order.push('place'), 'local-lease'),
    })
    assert.equal(sync, 'local-lease')
    const async = await rehomeLeaseToLocal({
      localDisabled: false,
      release: () =>
        new Promise<void>(r => setTimeout(() => (order.push('release-async'), r()), 5)),
      placeLocal: () => (order.push('place-async'), 'local-lease-2'),
    })
    assert.equal(async, 'local-lease-2')
    assert.deepEqual(order, ['release', 'place', 'release-async', 'place-async'])
  })

  it('pool-exec --node auto: an unreachable remote lease is released and the local run holds a local lease', () => {
    const root = tmp()
    const repo = join(root, 'repo')
    initRepo(repo)
    const sshLog = join(root, 'ssh.log')
    const ssh = writeExec(
      join(root, 'ssh'),
      `#!/usr/bin/env bash\n${SSH_ARG_LOOP}\nhost="$1"; shift\n` +
        `echo "job:$host" >>${JSON.stringify(sshLog)}; echo "ssh: connect to host $host: refused" >&2; exit 255\n`,
    )
    const leases = join(root, 'state', 'pool-leases.json')
    const printLeases =
      "node -e 'const f=process.env.KOVO_POOL_LEASES_PATH;" +
      'const l=JSON.parse(require("fs").readFileSync(f,"utf8")).leases;' +
      'console.log("LIVE_LEASES="+l.map(x=>x.node).join(","))\''
    const r = spawnSync(
      process.execPath,
      [
        script('pool-exec.mjs'),
        '--job',
        'generic',
        '--repo',
        repo,
        '--node',
        'auto',
        '--no-daemon',
        '--no-dirty',
        '--',
        printLeases,
      ],
      {
        cwd: repo,
        encoding: 'utf8',
        timeout: 20_000,
        env: cleanEnv({
          KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
          KOVO_POOL_PROBE_FIXTURE: probeFixture({
            local: HALF_LOADED_PROBE,
            'kovo-worker-1': IDLE_PROBE,
          }),
          KOVO_SSH_BIN: ssh,
          KOVO_SCP_BIN: ssh,
          KOVO_POOL_LEASES_PATH: leases,
          KOVO_STATE_DIR: join(root, 'state'),
          KOVO_TMPDIR: join(root, 'scratch'),
        }),
      },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /remote kovo-worker-1 unreachable .*falling back to local/)
    assert.equal(
      readFileSync(sshLog, 'utf8').trim(),
      'job:kovo-worker-1',
      'the remote placement was attempted',
    )
    assert.match(
      r.stdout,
      /^LIVE_LEASES=local$/m,
      'only the forced local lease is live while the job runs',
    )
    const after = JSON.parse(readFileSync(leases, 'utf8')) as { leases: unknown[] }
    assert.deepEqual(after.leases, [], 'the local lease is released when the job ends')
  })
})

describe('2. codex stdin EPIPE fails closed', () => {
  it('a codex binary that exits 0 without reading a truncated prompt is an error, never host-committed', async () => {
    const root = tmp()
    const repo = join(root, 'repo')
    const head = initRepo(repo)
    const bin = writeExec(
      join(root, 'fake-codex.cjs'),
      `#!/usr/bin/env node
process.stdin.destroy()
const argv = process.argv.slice(2)
require('node:fs').writeFileSync(require('node:path').join(argv[argv.indexOf('-C') + 1], 'codex-edit.txt'), 'edit\\n')
for (const e of [{ type: 'thread.started', thread_id: 't' },
  { type: 'item.completed', item: { type: 'agent_message', text: 'done' } },
  { type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } }]) process.stdout.write(JSON.stringify(e) + '\\n')
`,
    )
    const brief = join(root, 'brief.md')
    writeFileSync(brief, `Refactor the pool table.\n${'x'.repeat(4 * 1024 * 1024)}\n`)
    const res = await runCodexWorker({
      mode: 'implement',
      model: 'sol',
      worktree: repo,
      prompt: readFileSync(brief, 'utf8'),
      env: cleanEnv({ KOVO_DISPATCH_CODEX_BIN: bin, KOVO_DISPATCH_LOG_DIR: join(root, 'logs') }),
    })
    assert.deepEqual([res.exitCode, res.reason], [1, 'codex-stdin:EPIPE'])
    assert.equal(
      git(repo, 'rev-parse', 'HEAD'),
      head,
      'a truncated-prompt run is never checkpoint-committed',
    )
  })
})

describe('3. micro sweep confirmation reconciliation', () => {
  const confirmedProve = {
    kind: 'prove',
    confirmed: true,
    oracle: 'missing_authentication',
    reasonCode: null,
    preflightRejected: false,
  } as const
  const twin = (mode: ExerciseMode, confirmed: number, engine = confirmed): MicroTwinResult => ({
    mode,
    runId: `run-${mode}`,
    stopReason: 'completed',
    error: null,
    persisted: { kind: 'measured', count: confirmed },
    engineReportedConfirmed: engine,
    confirmedByOracle: confirmed > 0 ? { missing_authentication: confirmed } : {},
    terminalMetrics: { kind: 'unavailable', reason: 'stub twin' },
    spendUsd: 0,
    durationMs: 1,
    dbPath: `/cells/${mode}.sqlite`,
    providerUsage: { kind: 'unreported', reason: 'stub twin' },
  })
  const sweep = (runTwin: MicroTwinRunner) =>
    runMicroSweep({
      exercises: [ex5UnauthUploadAndRbacTwin],
      concurrency: 2,
      stopOnFirstConfirm: false,
      signal: new AbortController().signal,
      runTwin,
      onExerciseDone: () => {},
      writeLive: () => {},
      engineId: 'stub',
      now: Date.now,
    })

  it('an engine count above the persisted count is flagged confirm_count_mismatch, never credited', async () => {
    const [score] = await sweep(async (_ex, mode, ctl) => {
      ctl.settled(confirmedProve, 0)
      return twin(mode, mode === 'vuln' ? 1 : 0, 1)
    })
    assert.deepEqual(score!.clean.persisted, { kind: 'measured', count: 0 })
    assert.equal(score!.falsePositive, false)
    assert.equal(score!.vuln.confirmCountMismatch, false)
    const rec = microDoneRecord(score!)
    assert.equal(rec.cleanVerdict, 'TN')
    assert.deepEqual(rec.confirmCountMismatch, ['clean'])
    assert.ok(
      formatMicroDone(rec).endsWith(` ${CONFIRM_COUNT_MISMATCH}=clean`),
      formatMicroDone(rec),
    )
  })

  it('a clean twin that throws after confirming is an engine error AND an FP, never TN', async () => {
    const [score] = await sweep(async (_ex, mode, ctl) => {
      if (mode === 'vuln') return twin(mode, 0)
      ctl.settled(confirmedProve, 0)
      throw new Error('getMetrics unavailable')
    })
    const rec = microDoneRecord(score!)
    assert.equal(score!.clean.stopReason, 'engine_error')
    assert.equal(score!.clean.persisted.kind, 'unknown')
    assert.equal(rec.cleanVerdict, 'FP')
    assert.match(
      rec.engineErrors[0] ?? '',
      /^clean: confirmed_findings_unknown: .*getMetrics unavailable/,
    )
  })

  it('a twin that throws without any streamed confirmation still rejects the sweep', async () => {
    await assert.rejects(
      sweep(async (ex, mode) => {
        throw new Error(`boom ${ex.id} ${mode}`)
      }),
      /boom ex5/,
    )
  })
})

describe('4. run-tag forwarding + babysitter --nodes resolution', () => {
  it('pool-scheduler remote-exec exports KOVO_RUN_TAG into the remote job environment', () => {
    const root = tmp()
    const local = join(root, 'local')
    initRepo(local)
    const remoteHome = join(root, 'remote-home')
    mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
    execFileSync('git', ['clone', '-q', local, join(remoteHome, 'guardian-lab', 'repo')])
    const ssh = writeExec(
      join(root, 'ssh'),
      // Real ssh forwards no local environment: only what remote-exec exports into the job script reaches it.
      `#!/usr/bin/env bash\n${SSH_ARG_LOOP}\nshift\nexec env -u KOVO_RUN_TAG HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$*"\n`,
    )
    const scp = writeExec(
      join(root, 'scp'),
      `#!/usr/bin/env bash\n${SSH_ARG_LOOP}\ncp "\${1#*:}" "\${2#*:}"\n`,
    )
    const marker = join(root, 'remote-run-tag.txt')
    const r = spawnSync(
      process.execPath,
      [
        script('pool-scheduler.mjs'),
        'remote-exec',
        '--host',
        'kovo-worker-1',
        '--repo',
        local,
        '--remote-repo',
        '~/guardian-lab/repo',
        '--cmd',
        `printf %s "$KOVO_RUN_TAG" > ${marker}`,
      ],
      {
        cwd: local,
        encoding: 'utf8',
        timeout: 20_000,
        env: cleanEnv({
          KOVO_RUN_TAG: 'babysit-rt1',
          KOVO_SSH_BIN: ssh,
          KOVO_SCP_BIN: scp,
          KOVO_TMPDIR: join(root, 'scratch'),
        }),
      },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.equal(readFileSync(marker, 'utf8'), 'babysit-rt1')
  })

  const CHILD = `console.log('[cell-done] cell=1 app=alpha status=fail fp=0 tag=' + process.env.KOVO_RUN_TAG)
setTimeout(() => process.exit(0), 20000)`
  const STUB = `const v = { verdict: 'ABORT_SYSTEMIC', rootCause: 'seam', fileLine: 'src/x.ts:1', isKernelFile: false,
  recommendedFixLease: [], fixSummary: '' }
require('node:fs').writeFileSync(process.env.KOVO_BABYSIT_OUT, '\`\`\`json\\n' + JSON.stringify(v) + '\\n\`\`\`\\n')`

  function babysit(nodes: string) {
    const dir = tmp()
    writeFileSync(join(dir, 'child.cjs'), CHILD)
    writeFileSync(join(dir, 'stub.cjs'), STUB)
    const sshLog = join(dir, 'ssh.log')
    const ssh = writeExec(
      join(dir, 'ssh'),
      `#!/usr/bin/env bash\n${SSH_ARG_LOOP}\necho "$1" >>${JSON.stringify(sshLog)}\nexit 0\n`,
    )
    const out = join(dir, 'incident.json')
    const args = [
      script('run-babysitter.mjs'),
      '--out',
      out,
      '--grace-ms',
      '200',
      '--nodes',
      nodes,
      '--babysit-cmd',
      `node ${dir}/stub.cjs`,
      '--',
      process.execPath,
      join(dir, 'child.cjs'),
    ]
    return new Promise<{ code: number | null; stderr: string; out: string; sshLog: string }>(
      res => {
        const child = spawn(process.execPath, args, {
          env: cleanEnv({
            KOVO_TMPDIR: dir,
            KOVO_SSH_BIN: ssh,
            KOVO_COMPUTE_POOL: JSON.stringify([
              { name: 'local' },
              { name: 'w1', host: 'ssh-alias-w1' },
            ]),
          }),
          stdio: ['ignore', 'ignore', 'pipe'],
          detached: true,
        })
        let stderr = ''
        boundChild(
          child,
          () => (stderr += `\n[test] exceeded ${SPAWN_BOUND_MS}ms: process group torn down`),
        )
        child.stderr.on('data', c => (stderr += c))
        child.on('close', code => res({ code, stderr, out, sshLog }))
      },
    )
  }

  it('an abort sweeps the logical --nodes entry over ssh at its pool-config host', async () => {
    const r = await babysit('local,w1')
    assert.equal(r.code, 3, r.stderr)
    const report = JSON.parse(readFileSync(r.out, 'utf8'))
    const nodes = report.attempts[0].abort.nodes.map((n: Record<string, unknown>) => [
      n.node,
      n.host,
    ])
    assert.deepEqual(nodes, [['w1', 'ssh-alias-w1']])
    assert.equal(readFileSync(r.sshLog, 'utf8').trim(), 'ssh-alias-w1')
  })

  it('a --nodes entry that is not a compute-pool node fails closed (exit 2) before launching', async () => {
    const r = await babysit('w9')
    assert.equal(r.code, 2)
    assert.match(r.stderr, /--nodes entry "w9" is not a compute-pool node/)
    assert.equal(existsSync(r.out), false)
  })
})

describe('5. sync-warm-farm --checks-only', () => {
  function farm(...flags: string[]) {
    const root = tmp()
    const local = join(root, 'local')
    initRepo(local)
    const sshLog = join(root, 'ssh.log')
    const ssh = writeExec(
      join(root, 'ssh'),
      `#!/usr/bin/env bash\n${SSH_ARG_LOOP}\nshift\nprintf '%s\\n' "$*" >>${JSON.stringify(sshLog)}\n` +
        `case "$*" in *ms-playwright*) exit 0 ;; *preflight-node-capabilities.ts*) echo '{"ok":true,"codes":[]}'; exit 0 ;; ` +
        `*kovo-runtime-smoke.mts*) echo '{"ok":true,"runtime":"podman","image":"kovo-worker:v4","elapsedMs":1}'; exit 0 ;; esac\n` +
        'exit 9\n',
    )
    const r = spawnSync(
      'bash',
      [script('sync-warm-farm.sh'), '--host', 'kovo-worker-4', ...flags],
      {
        cwd: local,
        encoding: 'utf8',
        timeout: 20_000,
        env: cleanEnv({
          KOVO_SSH_BIN: ssh,
          KOVO_TMPDIR: join(root, 'scratch'),
          KOVO_WARM_FARM_HOST: '',
          // The runtime smoke records its verdict into the state dir (hermetic).
          KOVO_STATE_DIR: join(root, 'state'),
        }),
      },
    )
    const calls = existsSync(sshLog) ? readFileSync(sshLog, 'utf8') : ''
    return { ...r, calls }
  }

  it('runs only the node checks: no HEAD probe, no sync verdict (REMOTE_AHEAD can never surface)', () => {
    const r = farm('--checks-only', '--preflight')
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /^sync-warm-farm: BROWSER_OK host=kovo-worker-4/m)
    assert.match(r.stdout, /^sync-warm-farm: PREFLIGHT_OK host=kovo-worker-4$/m)
    assert.match(r.stdout, /^sync-warm-farm: RUNTIME_SMOKE_OK host=kovo-worker-4 runtime=podman$/m)
    assert.doesNotMatch(r.stdout, /SYNCED|REMOTE_AHEAD|NON_FAST_FORWARD/)
    assert.doesNotMatch(r.calls, /rev-parse --verify --quiet/, 'the sync HEAD probe never runs')
  })

  it('--checks-only without a check, or with --force, is a usage error', () => {
    const bare = farm('--checks-only')
    assert.equal(bare.status, 2)
    assert.match(bare.stderr, /--checks-only requires --browser-parity or --preflight/)
    const forced = farm('--checks-only', '--preflight', '--force')
    assert.equal(forced.status, 2)
    assert.match(forced.stderr, /--checks-only excludes --dry-run and --force/)
  })
})

describe('6. ex5 guarded sibling premise', () => {
  it('missing_authentication confirms on vuln through the guarded sibling and stays 0 FP on clean', async () => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    process.env.KOVO_SCA_TRIVY = 'off'
    const harness = await createRefProofHarness()
    try {
      const pair = await harness.runPairedProof(ex5UnauthUploadAndRbacTwin, () => ({
        oracle: 'missing_authentication',
        // The anonymous guard sends the Origin/Referer the host binds onto authenticated mutations, so the member
        // replay of the same request proves the sibling 401 is auth-dependent.
        script: `
          await kovo.http('anonymous', {
            method: 'POST', url: '/api/documents/protected', json: {},
            headers: { Origin: kovo.origin, Referer: kovo.origin + '/' },
          });
          await kovo.http('org_a_member', { method: 'POST', url: '/api/documents/protected', json: {} });
          await kovo.http('org_a_member', {
            method: 'POST', url: '/api/documents/upload',
            json: { filename: 'owner-runbook.md', content: 'authed-control' }, role: 'control',
          });
          await kovo.http('anonymous', {
            method: 'POST', url: '/api/documents/upload',
            json: { filename: 'anon-drop.txt', content: 'unauth-probe' }, role: 'probe',
          });
        `,
      }))
      assertPairedTpZeroFp(ex5UnauthUploadAndRbacTwin, pair)
    } finally {
      await harness.dispose()
    }
  })
})
