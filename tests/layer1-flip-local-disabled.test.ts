/**
 * Early Layer-1 flip gate with this host's `local` node disabled (merge-batch-landing.mts `runLandingChecks` ->
 * scripts/lib/merge-early-layer1.sh): the legs (full build + Playwright) never run on the merge host. They run on a
 * leased pool node through `runEarlyLayer1OnPool`, and only their exit codes + TAP come back for a host `--rescore`.
 * No placed node is a typed `unavailable` -> landing `GATE_UNAVAILABLE` (`fault: 'infra'`), never a local run.
 *
 * Hermetic: real temp git repo + real bash lane loader + real `early-layer1-pool` CLI + real pool-scheduler `pick`
 * against an empty registry (no node placeable); the remote-run cases execute the real remote command in a local
 * stand-in worktree through an injected `runRemoteJob`.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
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
import {
  type PoolLayer1Io,
  type RemoteLayer1Job,
  runEarlyLayer1OnPool,
  runLandingChecks,
} from '../scripts/lib/merge-batch-landing.mts'

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'layer1-local-disabled-test',
  GIT_AUTHOR_EMAIL: 'layer1@test.local',
  GIT_COMMITTER_NAME: 'layer1-local-disabled-test',
  GIT_COMMITTER_EMAIL: 'layer1@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, tag: string): string {
  const d = mkdtempSync(join(tmpdir(), `kovo-l1-local-off-${tag}-`))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Scoped process.env overrides (the landing lanes and the pool CLI inherit them), restored after the test. */
function withEnv(t: TestContext, vars: Record<string, string | undefined>): void {
  const saved = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  const apply = (v: Record<string, string | undefined>) => {
    for (const [k, val] of Object.entries(v)) {
      if (val === undefined) delete process.env[k]
      else process.env[k] = val
    }
  }
  apply(vars)
  t.after(() => apply(saved))
}

/** A repo whose tip touches src/server/engine/ and ships a stand-in flip gate that records any local run. */
function promotionRepo(t: TestContext, marker: string) {
  const repo = tmp(t, 'repo')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(
    join(repo, 'scripts', 'verify-flip-gates.sh'),
    `#!/bin/bash\necho "$@" >>'${marker}'\nexit 0\n`,
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  mkdirSync(join(repo, 'src', 'server', 'engine'), { recursive: true })
  writeFileSync(join(repo, 'src', 'server', 'engine', 'loop.ts'), 'export const loop = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feat(engine): loop')
  return { repo, base, tip: git('rev-parse', 'HEAD') }
}

describe('early Layer-1 flip gate with local disabled', () => {
  test('no pool node placeable: GATE_UNAVAILABLE infra fault, the flip gate never runs locally', async t => {
    const state = tmp(t, 'state')
    const marker = join(tmp(t, 'marker'), 'ran-locally')
    withEnv(t, {
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }]),
      KOVO_STATE_DIR: state,
      KOVO_MERGE_LOG_DIR: undefined,
      KOVO_POOL_OFF: undefined,
      CI: undefined,
    })
    const { repo, base, tip } = promotionRepo(t, marker)
    const r = await runLandingChecks({
      repo,
      baseSha: base,
      tipSha: tip,
      refs: ['agents/c99-cutover'],
      integration: true,
      stateDir: state,
    })
    assert.equal(r.ok, false)
    assert.equal(!r.ok && r.fault, 'infra', JSON.stringify(r))
    assert.match(r.reason, /GATE_UNAVAILABLE: early Layer-1 flip gate: local node disabled/)
    assert.match(r.reason, /no pool node placed/)
    assert.equal(existsSync(marker), false, 'verify-flip-gates.sh ran on the merge host')
  })

  test('pool off (local is the only executor): the flip gate runs locally as before', async t => {
    const state = tmp(t, 'state')
    const marker = join(tmp(t, 'marker'), 'ran-locally')
    withEnv(t, { KOVO_POOL_OFF: '1', KOVO_STATE_DIR: state, KOVO_MERGE_LOG_DIR: undefined })
    const { repo, base, tip } = promotionRepo(t, marker)
    const r = await runLandingChecks({
      repo,
      baseSha: base,
      tipSha: tip,
      refs: ['agents/c99-cutover'],
      integration: true,
      stateDir: state,
    })
    assert.deepEqual(r, { ok: true, reason: '' })
    assert.match(readFileSync(marker, 'utf8'), /^--layer1 --artifacts /)
  })
})

/** Stand-in remote worktree whose flip gate writes Layer-1 artifacts (or none) and exits `rc`. */
function remoteWorktree(t: TestContext, writeArtifacts: boolean, rc: number): string {
  const wt = tmp(t, 'remote-wt')
  mkdirSync(join(wt, 'scripts'))
  const write = writeArtifacts
    ? [
        'mkdir -p "$art/layer1"',
        'printf "L1_RCS=build=0 unit0=0 e2e=1 \\nL1_LEG_RC=1\\n" >"$art/exit-codes"',
        'printf "TAP version 13\\n# pass 3\\n# fail 1\\n" >"$art/layer1/e2e.tap"',
        'printf "TAP version 13\\n# pass 9\\n# fail 0\\n" >"$art/layer1/unit0.tap"',
        'head -c 4096 /dev/zero >"$art/layer1/workflow-durable-transcript-1280.png"',
        'echo noisy >"$art/layer1/leg.log"',
      ]
    : []
  const script = [
    '#!/bin/bash',
    'art=""; while [ $# -gt 0 ]; do [ "$1" = --artifacts ] && art="$2"; shift; done',
    'echo "legs running" >&2',
    ...write,
    `exit ${rc}`,
  ].join('\n')
  writeFileSync(join(wt, 'scripts', 'verify-flip-gates.sh'), `${script}\n`)
  chmodSync(join(wt, 'scripts', 'verify-flip-gates.sh'), 0o755)
  return wt
}

function fakeIo(
  pickJson: string,
  remote: (job: RemoteLayer1Job) => { ok: boolean; exitCode: number; reason?: string },
) {
  const calls: string[][] = []
  const jobs: RemoteLayer1Job[] = []
  const io: PoolLayer1Io = {
    scheduler: args => {
      calls.push([...args])
      return { status: 0, stdout: args[0] === 'pick' ? pickJson : '{}', stderr: '' }
    },
    runRemoteJob: async job => {
      jobs.push(job)
      return remote(job)
    },
    renewLease: () => ({}),
    say: () => {},
  }
  return { io, calls, jobs }
}
const PLACED = JSON.stringify({
  action: 'place',
  local: false,
  host: 'kw-1',
  node: 'kw-1',
  leaseId: 'lease-1',
})

/** Runs the real remote command in `wt` the way the remote job script would (cwd = the job worktree). */
function execIn(wt: string) {
  return (job: RemoteLayer1Job) => {
    const r = spawnSync('bash', ['-c', job.cmd], { cwd: wt, encoding: 'utf8' })
    job.stdout.write(r.stdout)
    return { ok: r.status === 0, exitCode: r.status ?? 1 }
  }
}

describe('runEarlyLayer1OnPool', () => {
  test('ships only exit-codes + TAP back from the placed node at the tip, then releases the lease', async t => {
    const wt = remoteWorktree(t, true, 1)
    const artDir = join(tmp(t, 'art'), 'artifacts')
    const { io, calls, jobs } = fakeIo(PLACED, execIn(wt))
    const run = await runEarlyLayer1OnPool({ repo: wt, tipSha: 'a'.repeat(40), artDir }, io)
    assert.deepEqual(run, { kind: 'ran', node: 'kw-1' })
    assert.equal(jobs.length, 1)
    assert.equal(jobs[0]!.host, 'kw-1')
    assert.equal(jobs[0]!.baseRef, 'a'.repeat(40))
    assert.ok(
      calls[0]!.includes('--exclude-node') && calls[0]!.includes('local'),
      'pick never places local',
    )
    assert.match(readFileSync(join(artDir, 'exit-codes'), 'utf8'), /L1_LEG_RC=1/)
    assert.match(readFileSync(join(artDir, 'layer1', 'e2e.tap'), 'utf8'), /# fail 1/)
    assert.ok(existsSync(join(artDir, 'layer1', 'unit0.tap')))
    assert.equal(existsSync(join(artDir, 'layer1', 'workflow-durable-transcript-1280.png')), false)
    assert.equal(existsSync(join(artDir, 'layer1', 'leg.log')), false)
    assert.deepEqual(calls.at(-1), ['release', '--lease-id', 'lease-1', '--json'])
  })

  test('no placement: unavailable, no remote job', async t => {
    const artDir = join(tmp(t, 'art'), 'artifacts')
    const { io, jobs } = fakeIo(
      JSON.stringify({ action: 'wait', reason: 'no_eligible_node' }),
      () => {
        throw new Error('must not run')
      },
    )
    const run = await runEarlyLayer1OnPool({ repo: artDir, tipSha: 'b'.repeat(40), artDir }, io)
    assert.deepEqual(run, { kind: 'unavailable', reason: 'no pool node placed (no_eligible_node)' })
    assert.equal(jobs.length, 0)
  })

  test('unreachable node: unavailable (never a local fallback), lease released', async t => {
    const artDir = join(tmp(t, 'art'), 'artifacts')
    const { io, calls } = fakeIo(PLACED, () => ({
      ok: false,
      exitCode: 75,
      reason: 'ssh_unreachable',
    }))
    const run = await runEarlyLayer1OnPool({ repo: artDir, tipSha: 'c'.repeat(40), artDir }, io)
    assert.equal(run.kind, 'unavailable')
    assert.match(
      run.kind === 'unavailable' ? run.reason : '',
      /remote @kw-1 exit 75 ssh_unreachable/,
    )
    assert.deepEqual(calls.at(-1), ['release', '--lease-id', 'lease-1', '--json'])
  })

  test('remote legs that left no exit-codes: unavailable, nothing to rescore', async t => {
    const wt = remoteWorktree(t, false, 2)
    const artDir = join(tmp(t, 'art'), 'artifacts')
    const { io } = fakeIo(PLACED, execIn(wt))
    const run = await runEarlyLayer1OnPool({ repo: wt, tipSha: 'd'.repeat(40), artDir }, io)
    assert.deepEqual(run, {
      kind: 'unavailable',
      reason: 'remote @kw-1: the Layer-1 legs left no exit-codes',
    })
    assert.equal(existsSync(join(artDir, 'exit-codes')), false)
  })
})
