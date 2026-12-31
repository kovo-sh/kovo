/**
 * One worker that accepts the connection and then hangs must not stop `kovo-pool-sync.mjs` for all: each step has the time
 * limit of sync-remote-main.mjs, the node gets an error, and the other nodes finish and are reported.
 *
 * `ssh` and `scp` are real processes: fakes that hang for one host (they ignore SIGTERM, and a child of theirs holds the
 * output pipe) and run the command under a fake remote `$HOME` for the others.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fakeBashTool } from './helpers/fake-tool.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

interface RunOpts {
  readonly timeout?: number
}
interface RunResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}
interface NodeResult {
  readonly node: string
  readonly status: string
  readonly error: string | null
  readonly guardian: { readonly state: string; readonly detail: string | null }
  readonly nodeRegistry: { readonly state: string }
}
interface Deps {
  readonly env: NodeJS.ProcessEnv
  readonly repoRoot: string
  readonly stepTimeoutMs?: number
  readonly run?: (cmd: string, args: readonly string[], o?: RunOpts) => Promise<RunResult>
}
const { parseArgs, poolSync } = (await import('../scripts/kovo-pool-sync.mjs' as string)) as {
  parseArgs: (argv: readonly string[]) => object
  poolSync: (opts: object, deps: Deps) => Promise<{ exitCode: number; nodes: NodeResult[] }>
}
const { SYNC_STEP_TIMEOUT_MS } = (await import('../scripts/sync-remote-main.mjs' as string)) as {
  SYNC_STEP_TIMEOUT_MS: number
}

/** The limit the hanging cases run under; the fakes hang far longer. */
const STEP_MS = 3_000
/** Without a limit the sync waits as long as the fakes hang: fail before that. */
const HANG_BOUND = { timeout: 30_000 }

/** Bounded, so that a failing run leaves nothing behind for long. */
const HANG = `trap '' TERM; for _ in {1..45}; do sleep 1; done; exit 1`
const SSH = `printf '%s\\n' "\${*//$'\\n'/ }" >>'@ROOT@/ssh.log'
control=; [[ " $* " == *' -O exit '* ]] && control=1
while [[ $# -gt 0 && "$1" != -- ]]; do shift; done
shift; host="$1"; shift
if [[ "$host" == hung ]]; then ${HANG}; fi
[[ -n "$control" ]] && exit 0
if [[ "$*" == *GUARDIAN_REPO=* ]]; then
  sha="$(git -C "@ROOT@/$host/guardian-lab/repo" rev-parse HEAD)"
  printf 'GUARDIAN_REPO=ok\\nGUARDIAN_HEAD=%s\\nGUARDIAN_REF=%s\\n' "$sha" "$sha"
  printf 'GUARDIAN_ATTACHED=refs/heads/main\\nGUARDIAN_WORKER_DEPS=none\\nIMAGE=@IMAGE@\\n'
  exit 0
fi
HOME="@ROOT@/$host" exec sh -c "$*"
`

function fixture(t: TestContext, names: readonly string[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hanging-node-'))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }))
  const [bin, repo] = [join(root, 'bin'), join(root, 'local')]
  mkdirSync(bin)
  const env = hermeticHostEnv(root, {
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [{ name: 'local' }, ...names.map(name => ({ name }))],
    }),
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: root, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Readonly<Record<string, string>>) => {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(join(repo, path, '..'), { recursive: true })
      writeFileSync(join(repo, path), text)
    }
    git('-C', repo, 'add', '-A')
    git('-C', repo, 'commit', '-q', '-m', 'files')
  }
  git('init', '-q', '-b', 'main', repo)
  commit({ 'worker/index.ts': 'export {}\n' })
  const fakes = () => {
    const placed = SSH.replaceAll('@ROOT@', root).replaceAll(
      '@IMAGE@',
      git('-C', repo, 'rev-parse', 'HEAD:worker'),
    )
    fakeBashTool(join(bin, 'ssh'), placed)
    fakeBashTool(join(bin, 'scp'), `echo "$*" >>'${root}/scp.log'; ${HANG}`)
  }
  /** A worker whose checkout is at the coordinator's current commit. */
  const checkout = (name: string) =>
    git('clone', '-q', repo, join(root, name, 'guardian-lab', 'repo'))
  return { root, env, repo, commit, fakes, checkout }
}

describe('kovo-pool-sync with a worker that hangs', { concurrency: 3 }, () => {
  test(
    'a node that hangs gets an error, the other one is synced and reported',
    HANG_BOUND,
    async t => {
      const f = fixture(t, ['hung', 'fine'])
      f.checkout('fine')
      f.fakes()
      const deps = { env: f.env, repoRoot: f.repo, stepTimeoutMs: STEP_MS }
      const res = await poolSync(parseArgs([]), deps)
      const [hung, fine] = res.nodes
      assert.equal(res.exitCode, 1)
      assert.deepEqual([hung?.node, hung?.status, hung?.error], ['hung', 'error', 'step_timeout'])
      assert.deepEqual([fine?.node, fine?.status, fine?.error], ['fine', 'synced', null])
      assert.equal(fine?.guardian.state, 'ok')
      assert.equal(fine?.nodeRegistry.state, 'synced')
      // The node stops at the step that ran out of time; only the closing of its connection follows.
      const calls = readFileSync(join(f.root, 'ssh.log'), 'utf8').split('\n')
      assert.equal(calls.filter(l => l.includes(' -- hung')).length, 2, calls.join('\n'))
    },
  )

  test(
    'a step of sync-remote-main has the limit too, and frees its host lock',
    HANG_BOUND,
    async t => {
      const f = fixture(t, ['late', 'fine'])
      f.checkout('late')
      f.commit({ 'note.txt': 'the bundle to copy, and the copy hangs\n' })
      f.checkout('fine')
      f.fakes()
      const deps = { env: f.env, repoRoot: f.repo, stepTimeoutMs: STEP_MS }
      const [late, fine] = (await poolSync(parseArgs([]), deps)).nodes
      assert.deepEqual([late?.status, late?.error], ['error', 'step_timeout'])
      assert.equal(fine?.status, 'synced')
      // The bundle copy was the step that hung; its lock and its local bundle are gone.
      assert.match(readFileSync(join(f.root, 'scp.log'), 'utf8'), /main\.bundle late:.*\n$/)
      const state = f.env.KOVO_STATE_DIR ?? assert.fail('KOVO_STATE_DIR')
      assert.deepEqual(
        readdirSync(state).filter(n => n.startsWith('sync-remote-')),
        [],
      )
      assert.deepEqual(readdirSync(join(f.root, 'home', '.cache', 'kovo', 'tmp')), [])
    },
  )

  test('every ssh and scp call has the keepalive, and all but the long steps have the limit', async t => {
    const f = fixture(t, ['w'])
    f.commit({
      'package.json': '{}\n',
      'package-lock.json': '{}\n',
      'scripts/lib/pool-sync-deps.mts': '',
    })
    const head = spawnSync('git', ['-C', f.repo, 'rev-parse', 'HEAD'], { encoding: 'utf8' })
    const sha = head.stdout.trim()
    const calls: { readonly args: string; readonly timeout: number | undefined }[] = []
    const run: Deps['run'] = async (cmd, args, o) => {
      if (cmd !== f.env.KOVO_SSH_BIN && cmd !== f.env.KOVO_SCP_BIN) {
        const r = spawnSync(cmd, args, { env: f.env, encoding: 'utf8' })
        return { code: r.status, stdout: r.stdout, stderr: r.stderr }
      }
      calls.push({ args: args.join(' '), timeout: o?.timeout })
      const state =
        `GUARDIAN_REPO=ok\nGUARDIAN_HEAD=${sha}\nGUARDIAN_REF=${sha}\n` +
        'GUARDIAN_ATTACHED=refs/heads/main\nGUARDIAN_WORKER_DEPS=stale\nIMAGE=missing\n'
      return { code: 0, stdout: args.at(-1)?.includes('GUARDIAN_REPO=') ? state : '', stderr: '' }
    }
    await poolSync(parseArgs(['--with-image']), { env: f.env, repoRoot: f.repo, run })

    for (const { args } of calls)
      assert.match(args, /-o ServerAliveInterval=\d+ -o ServerAliveCountMax=\d+ .*-- w\b/s)
    assert.match(calls.at(-1)?.args ?? '', / -O exit -- w$/)
    // An image build downloads and compiles; an install first waits for a lock that is stale after 30 minutes only.
    const LONG = [/worker-source-hash\.sh/, /kovo-pool-sync-worker-deps\.log/, /'--repair'/]
    for (const step of LONG) assert.equal(calls.filter(c => step.test(c.args)).length, 1, `${step}`)
    for (const { args, timeout } of calls) {
      const long = LONG.some(step => step.test(args))
      assert.equal(timeout, long ? undefined : SYNC_STEP_TIMEOUT_MS, args)
    }
  })
})
