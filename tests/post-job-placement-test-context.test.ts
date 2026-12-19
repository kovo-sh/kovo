/**
 * Post-job placement under `node --test`: every post-job kind (reviews, preflight, pre-enqueue) places local with
 * `why: 'test-context'` and never asks the real pool-scheduler (whose pick would ssh to fleet nodes), unless the
 * caller injected its own transport (a scripted spawnSync, or a KOVO_SSH_BIN shim + KOVO_COMPUTE_POOL registry).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PJP = join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')
const pjp = await import(pathToFileURL(PJP).href)
const JOB = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
const KINDS = ['kernel-review', 'preflight-review', 'pre-enqueue-check'] as const
type Res = { status: number | null; stdout?: string; stderr?: string }

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'pjp-test-context-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** `ssh` / `scp` shims on PATH that record every invocation and fail, as an unreachable fleet node would. */
function sshShimPath(dir: string): { path: string; log: string } {
  const log = join(dir, 'ssh-calls.log')
  for (const bin of ['ssh', 'scp']) {
    const p = join(dir, bin)
    writeFileSync(p, `#!/bin/sh\necho "${bin} $*" >> '${log}'\nexit 255\n`)
    chmodSync(p, 0o755)
  }
  return { path: `${dir}:${process.env.PATH ?? ''}`, log }
}

const placeIn = (deps: object, kind: string) => {
  const lines: string[] = []
  const p = pjp.withPostJobPlacement(
    JOB,
    kind,
    { repoRoot: REPO_ROOT, say: (l: string) => lines.push(l), ...deps },
    (placed: unknown) => placed,
  )
  return { p, lines }
}

describe('post-job placement in a test context', () => {
  const env = { ...process.env, KOVO_POOL_OFF: '', CI: '', NODE_TEST_CONTEXT: 'child' }

  for (const kind of KINDS) {
    test(`${kind}: no injected transport places local (test-context) without asking the scheduler`, () => {
      const viaDefault = placeIn({ env }, kind)
      const viaNodeSpawn = placeIn({ env, spawnSync }, kind)
      for (const { p, lines } of [viaDefault, viaNodeSpawn]) {
        assert.deepEqual(p, { where: 'local', why: 'test-context' })
        assert.deepEqual(lines, [
          `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=${kind} host=local reason=no_remote_eligible (test-context)`,
        ])
      }
    })
  }

  test('an injected scheduler spawn is still asked (remote placement stays testable)', () => {
    const seen: string[] = []
    const spawn = (_cmd: string, args: string[], _opts: SpawnSyncOptions): Res => {
      seen.push(String(args[1]))
      const d = { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: null }
      return { status: 0, stdout: `${JSON.stringify(d)}\n` }
    }
    const { p } = placeIn({ env, spawnSync: spawn }, 'pre-enqueue-check')
    assert.deepEqual(p, {
      where: 'remote',
      node: 'kovo-worker-1',
      host: 'kovo-worker-1',
      leaseId: null,
    })
    assert.deepEqual(seen, ['pick'])
  })

  test('KOVO_POOL_OFF still wins over the test-context reason', () => {
    const { p } = placeIn({ env: { ...env, KOVO_POOL_OFF: '1' } }, 'kernel-review')
    assert.deepEqual(p, { where: 'local', why: 'KOVO_POOL_OFF=1 / CI' })
  })
})

describe('real process: a script spawned by a test never ssh-es to a pool node', () => {
  /** A child node process (as kovo-dispatch / merge-train-queue run under a test) placing every post-job kind. */
  const placeInChild = (env: NodeJS.ProcessEnv) => {
    const code = [
      `const pjp = await import(${JSON.stringify(pathToFileURL(PJP).href)})`,
      `for (const kind of ${JSON.stringify(KINDS)}) {`,
      `  pjp.withPostJobPlacement(${JSON.stringify(JOB)}, kind,`,
      `    { repoRoot: ${JSON.stringify(REPO_ROOT)}, say: l => console.log(l) }, () => null)`,
      '}',
    ].join('\n')
    return spawnSync(process.execPath, ['--input-type=module', '-e', code], {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
  }

  test('inherited NODE_TEST_CONTEXT: every kind places local; the ssh shim is never invoked', t => {
    const dir = scratch(t)
    const shim = sshShimPath(dir)
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      NODE_TEST_CONTEXT: 'child',
      PATH: shim.path,
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    }
    delete env.KOVO_SSH_BIN
    const r = placeInChild(env)
    assert.equal(r.status, 0, r.stderr)
    const placed = r.stdout.trim().split('\n')
    assert.deepEqual(
      placed,
      KINDS.map(
        k =>
          `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=${k} host=local reason=no_remote_eligible (test-context)`,
      ),
    )
    assert.equal(existsSync(shim.log) ? readFileSync(shim.log, 'utf8') : '', '')
    assert.equal(existsSync(env.KOVO_POOL_LEASES_PATH!), false, 'no placement lease recorded')
  })
})
