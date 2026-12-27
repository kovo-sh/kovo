/**
 * Every headless pool node holds ITS OWN registry entry (`{ "nodes": [entry] }`, mode 0600) at the node's
 * `~/.config/kovo/compute-pool.json`, so `nodeRole()` there resolves `headless` (6 GiB reserve, 85% CPU) instead of
 * failing closed as `unknown` (a node the DEFAULT_POOL fallback does not list, e.g. `test-worker-9`).
 *
 * Real processes over a loopback boundary: an `ssh` shim (`KOVO_SSH_BIN`) runs each remote script with bash under a
 * separate fake remote `$HOME`, exactly as the node's login shell would. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, it, type TestContext } from 'node:test'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
// Script modules load by URL, as tests/worker-memcap-host-shape.test.ts does: the scripts run as real processes below.
const { loadPoolConfig } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-registry.mts')).href
)
const memcap = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'worker-memcap.mjs')).href
)
const { RESERVES } = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-profiles.mjs')).href
)
const POOL_JOIN = join(REPO_ROOT, 'scripts', 'pool-join.sh')
const POOL_SYNC = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const NODE = 'test-worker-9'
const GIB = 1024 ** 3

const root = mkdtempSync(join(tmpdir(), 'kovo-registry-ship-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** ssh shim: options up to `--`, then the host, then the remote command (run by bash under REMOTE_HOME). */
const SSH_SHIM = `#!/usr/bin/env bash
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift; shift # -- host
[[ $# -eq 0 ]] && exit 0 # ControlMaster -O exit
printf '%s\\n' "$*" >>"$SSH_LOG"
exec env HOME="$REMOTE_HOME" PATH="$STUB_BIN:$PATH" bash -c "$*"
`

function sandbox(label: string) {
  const dir = join(root, label)
  const bin = join(dir, 'bin')
  const stubBin = join(dir, 'stub-bin')
  const remoteHome = join(dir, 'remote-home')
  for (const d of [bin, stubBin, remoteHome]) mkdirSync(d, { recursive: true })
  writeFileSync(join(bin, 'ssh'), SSH_SHIM)
  writeFileSync(join(stubBin, 'docker'), '#!/bin/sh\nexit 1\n') // the fake node has no docker daemon
  for (const f of [join(bin, 'ssh'), join(stubBin, 'docker')]) chmodSync(f, 0o755)
  const env = hermeticHostEnv(dir, {
    KOVO_SSH_BIN: join(bin, 'ssh'),
    REMOTE_HOME: remoteHome,
    STUB_BIN: stubBin,
    SSH_LOG: join(dir, 'ssh.log'),
  })
  const remoteRegistry = join(remoteHome, '.config', 'kovo', 'compute-pool.json')
  return { dir, env, remoteHome, remoteRegistry }
}

function run(cmd: string, args: string[], env: Record<string, string>, input?: string) {
  const r = spawnSync(cmd, args, { cwd: REPO_ROOT, env, input, encoding: 'utf8', timeout: 60_000 })
  return { code: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
}

/** `run` without blocking the event loop, so concurrent cases overlap their real child processes. */
async function runAsync(t: TestContext, cmd: string, args: string[], env: Record<string, string>) {
  const r = await spawnAsync(t, cmd, args, { cwd: REPO_ROOT, env, signal: t.signal })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

/**
 * Live-join ssh shim (PATH-style: `-o k=v` pairs, optional `--`, host, command; pool-join's remote_step and
 * sync-warm-farm pass `--`, the runtime smoke CLI does not). Bootstrap, the git-bundle syncs, registry-ship and
 * verify run for real under REMOTE_HOME. Only the probes of node hardware / toolchains this host may lack are
 * answered on the wire: preflight facts, the deps install, and the node-check browser, runtime and node probes.
 * SHIP_MODE scripts the registry-ship hop: `real`, `unreachable` (ssh rc 255) or `mode-644` (a probe off 0600).
 */
const LIVE_SSH_SHIM = `#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac
done
shift # host
[[ $# -eq 0 ]] && exit 0
cmd="$*"
printf '%s\\0' "$cmd" >>"$SSH_LOG"
case "$cmd" in
  *": pool-join:preflight"*) cat "$PREFLIGHT_FACTS"; exit 0 ;;
  *": pool-join:deps"*) printf 'npm=skip\\nworker_npm=skip\\nimage=fresh\\nworker_hash=%s\\ndaemon_reload=skipped\\n' "$WORKER_HASH"; exit 0 ;;
  *": pool-join:registry-ship"*)
    case "$SHIP_MODE" in
      unreachable) exit 255 ;;
      mode-644) printf 'NODE_REGISTRY=%064d 644\\n' 0; exit 0 ;;
    esac ;;
  *"kovo-runtime-smoke.mts --host local"*) echo '{"ok":true,"runtime":"podman","image":"kovo-worker:v4","elapsedMs":1}'; exit 0 ;;
  *"preflight-node-capabilities.ts --json"*) echo '{"ok":true,"codes":[]}'; exit 0 ;;
  *"chrome-headless-shell"*) exit 0 ;;
esac
exec env HOME="$REMOTE_HOME" PATH="$STUB_BIN:$PATH" bash -c "$cmd"
`
const WORKER_HASH = 'f'.repeat(64)
/** Remote docker: verify's `docker info` / `image inspect` read back the deps step's worker hash. */
const LIVE_DOCKER_STUB = `#!/bin/sh
case "$1" in info) exit 0 ;; image) echo "$WORKER_HASH" ;; *) exit 1 ;; esac
`

function gitRepo(dir: string, env: Record<string, string>) {
  mkdirSync(dir, { recursive: true })
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['commit', '-q', '--allow-empty', '-m', 'seed'],
  ])
    assert.equal(run('git', ['-C', dir, ...args], env).code, 0)
}

/** Runs the real `pool-join.sh <node>` (no --dry-run) against a fresh fake node. */
async function liveJoin(
  t: TestContext,
  label: string,
  shipMode: 'real' | 'unreachable' | 'mode-644',
  extraFacts: string[] = [],
) {
  const sb = sandbox(label)
  const liveBin = join(sb.dir, 'live-bin')
  mkdirSync(liveBin)
  writeFileSync(join(liveBin, 'ssh'), LIVE_SSH_SHIM)
  writeFileSync(join(sb.dir, 'stub-bin', 'docker'), LIVE_DOCKER_STUB)
  for (const f of [join(liveBin, 'ssh'), join(sb.dir, 'stub-bin', 'docker')]) chmodSync(f, 0o755)
  const gitV = /(\d+\.\d+\.\d+)/.exec(run('git', ['--version'], sb.env).stdout)![1]
  const facts = join(sb.dir, 'preflight.facts')
  writeFileSync(
    facts,
    [
      'cpus=512',
      `ram_kb=${4096 * 1048576}`,
      'docker=ok',
      `node=${process.version}`,
      `git=${gitV}`,
      'fstype=btrfs',
      'cow=reflink',
      'rsync=ok',
      'claude=ok',
      'qemu=ok',
      'user=kovo',
      'podman=rootless',
      'cgroup=v2',
      'cgroup_delegate=cpu,memory,pids',
      'userns=enabled',
      'subids=allocated',
      'linger=yes',
      'kvm=rw',
      'npmrc=ok',
      'uvtoml=ok',
      'pkg=pacman',
      ...extraFacts,
      '',
    ].join('\n'),
  )
  const repo = join(sb.dir, 'guardian')
  const foundry = join(sb.dir, 'foundry')
  gitRepo(repo, sb.env)
  gitRepo(foundry, sb.env)
  const poolConfig = join(sb.env.KOVO_STATE_DIR!, 'compute-pool.json')
  const sshLog = join(sb.dir, 'ssh.log')
  const env = {
    ...sb.env,
    KOVO_SSH_BIN: join(liveBin, 'ssh'),
    SSH_LOG: sshLog,
    PREFLIGHT_FACTS: facts,
    WORKER_HASH,
    SHIP_MODE: shipMode,
  }
  const args = [POOL_JOIN, NODE, '--pool-config', poolConfig, '--repo-dir', repo]
  const r = await runAsync(t, 'bash', [...args, '--foundry-dir', foundry], env)
  const log = (() => {
    try {
      return readFileSync(sshLog, 'utf8').split('\0').filter(Boolean)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
      throw err
    }
  })()
  return { ...r, sb, poolConfig, sshLog: log }
}

function assertOwnHeadlessRegistry(remoteRegistry: string, remoteHome: string) {
  assert.equal(statSync(remoteRegistry).mode & 0o777, 0o600)
  const doc = JSON.parse(readFileSync(remoteRegistry, 'utf8'))
  assert.deepEqual(
    doc.nodes.map((n: { name: string }) => n.name),
    [NODE],
    'only the node itself, never siblings or `local`',
  )
  assert.equal(doc.nodes[0].interactive, false)
  // On the node: the live registry read nodeRole() falls back to, from that node's own $HOME.
  const env = { HOME: remoteHome, KOVO_POOL_NODE: NODE }
  const registry = loadPoolConfig({ env })
  assert.equal(memcap.nodeRole(env, registry), 'headless')
  const caps = memcap.proportionalSliceCaps('headless', { totalMemBytes: 64 * GIB, cpuCount: 20 })
  assert.equal(caps.kind, 'proportional')
  assert.equal(caps.budgetBytes, (64 - RESERVES.headless.ramGb) * GIB, '6 GiB headless RAM reserve')
  assert.equal(RESERVES.headless.ramGb, 6)
  assert.equal(caps.cpuQuotaPercent, 20 * 85, '85% CPU quota')
}

// Every case owns its sandbox (HOME / TMPDIR / KOVO_STATE_DIR via hermeticHostEnv) or scratch dir, so all cases run
// concurrently: the fixed lock-hold / wait windows overlap the real pool-join runs instead of queueing behind them.
describe('pool-join registry ship (real process)', { concurrency: true }, () => {
  describe('pool-join ships the node its own single-entry registry', { concurrency: true }, () => {
    it('dry-run plans the single-entry doc and touches neither the coordinator registry nor the node', async t => {
      const sb = sandbox('join')
      const poolConfig = join(sb.dir, 'coordinator', 'compute-pool.json')
      mkdirSync(join(sb.dir, 'coordinator'), { recursive: true })
      const coordinator = {
        nodes: [
          { name: 'local', interactive: true },
          { name: 'test-worker-8', host: 'test-worker-8', interactive: false },
        ],
      }
      writeFileSync(poolConfig, `${JSON.stringify(coordinator)}\n`)
      const plan = await runAsync(
        t,
        'bash',
        [
          POOL_JOIN,
          NODE,
          '--dry-run',
          '--pool-config',
          poolConfig,
          '--foundry-dir',
          join(sb.dir, 'none'),
        ],
        sb.env,
      )
      assert.equal(plan.code, 0, plan.stderr)
      assert.match(plan.stdout, /ship test-worker-9:~\/\.config\/kovo\/compute-pool\.json/)
      const line = plan.stdout.split('\n').find(l => l.startsWith('pool-join: NODE_REGISTRY plan '))
      assert.ok(line, plan.stdout)
      assert.match(line, / path=~\/\.config\/kovo\/compute-pool\.json mode=0600 /)
      const doc = JSON.parse(/ doc=(\{.*\}) [0-9a-f]{64}$/.exec(line)![1]!)
      assert.deepEqual(doc, {
        nodes: [{ name: NODE, host: NODE, interactive: false, layout: doc.nodes[0].layout }],
      })
      assert.equal(
        readFileSync(poolConfig, 'utf8'),
        `${JSON.stringify(coordinator)}\n`,
        'dry-run writes nothing',
      )
      assert.throws(() => statSync(sb.remoteRegistry), /ENOENT/, 'dry-run never touches the node')
    })

    it('a live join (no --dry-run) ships it through remote_step: 0600, PATH-injected, READY', async t => {
      const live = await liveJoin(t, 'live', 'real')
      assert.equal(live.code, 0, `${live.stdout}\n${live.stderr}`)
      assert.match(
        live.stdout,
        /^pool-join: NODE_REGISTRY node=test-worker-9 .* probe=[0-9a-f]{64} 600$/m,
      )
      assert.match(live.stdout, /^pool-join: READY node=test-worker-9 /m)
      assertOwnHeadlessRegistry(live.sb.remoteRegistry, live.sb.remoteHome)
      // remote_step's rewrite: the marker line, then the scheduler's REMOTE_PATH_PREFIX, then the CLI's script body.
      const ship = live.sshLog.find(c => c.includes(': pool-join:registry-ship'))
      assert.ok(ship, live.sshLog.join('\n'))
      assert.match(
        ship,
        /: pool-join:registry-ship\nexport PATH="\$HOME\/\.local\/bin:[^\n]*:\$PATH"\nexec <<</,
      )
      const coordinator = JSON.parse(readFileSync(live.poolConfig, 'utf8'))
      assert.ok(
        coordinator.nodes.some((n: { name: string }) => n.name === NODE),
        'coordinator upsert ran first',
      )
    })

    it('fails closed: ssh rc 255 -> UNREACHABLE exit 75; a non-0600 probe -> FAILED reason=unverified', async t => {
      const [unreachable, badMode] = await Promise.all([
        liveJoin(t, 'ship-255', 'unreachable'),
        liveJoin(t, 'ship-0644', 'mode-644'),
      ])
      assert.equal(unreachable.code, 75, unreachable.stdout)
      assert.match(
        unreachable.stdout,
        /^pool-join: UNREACHABLE node=test-worker-9 .* step=registry-ship /m,
      )
      assert.doesNotMatch(unreachable.stdout, /^pool-join: (NODE_REGISTRY|READY) /m)

      assert.equal(badMode.code, 1, badMode.stdout)
      assert.match(badMode.stdout, / probe=[0-9a-f]{64} 644$/m)
      assert.match(
        badMode.stdout,
        /^pool-join: FAILED node=test-worker-9 step=registry-ship reason=unverified$/m,
      )
      assert.doesNotMatch(badMode.stdout, /^pool-join: READY /m)
    })
  })

  describe('pool-join preflight checks kernel.keys.maxkeys', { concurrency: true }, () => {
    it('below 2000: fails the preflight and prints the root-only fix, never running it', async t => {
      const low = await liveJoin(t, 'maxkeys-low', 'real', ['maxkeys=1999'])
      assert.equal(low.code, 1, `${low.stdout}\n${low.stderr}`)
      assert.match(low.stdout, /^pool-join: PREFLIGHT node=test-worker-9 .* maxkeys=1999$/m)
      const fix =
        `ssh -t ${NODE} 'printf "kernel.keys.maxkeys=2000\\n" | ` +
        `sudo tee /etc/sysctl.d/90-kovo-keys.conf >/dev/null && sudo sysctl -e --system >/dev/null'`
      assert.ok(low.stdout.split('\n').includes(fix), low.stdout)
      assert.match(
        low.stdout,
        /^pool-join: FAILED node=test-worker-9 step=preflight reason=maxkeys-1999-below-2000$/m,
      )
      assert.equal(low.sshLog.length, 1, 'only the probe reached the node')
      assert.doesNotMatch(low.sshLog[0]!, /\bsudo\b/)

      // The probe itself, run for real: it reports this host's value, empty where the kernel exposes none.
      const podman = join(low.sb.dir, 'stub-bin', 'podman')
      writeFileSync(podman, '#!/bin/sh\nexit 1\n')
      chmodSync(podman, 0o755)
      const path = `${join(low.sb.dir, 'stub-bin')}:${low.sb.env.PATH}`
      const env = { ...low.sb.env, HOME: low.sb.remoteHome, PATH: path }
      const probe = await runAsync(t, 'bash', ['-c', low.sshLog[0]!], env)
      const sysctl = '/proc/sys/kernel/keys/maxkeys'
      const own = existsSync(sysctl) ? readFileSync(sysctl, 'utf8').trim() : ''
      assert.ok(probe.stdout.split('\n').includes(`maxkeys=${own}`), probe.stdout + probe.stderr)
    })

    it('at 2000, or unreadable: no problem and no fix', async t => {
      const [atFloor, unknown] = await Promise.all([
        liveJoin(t, 'maxkeys-floor', 'real', ['maxkeys=2000']),
        liveJoin(t, 'maxkeys-unknown', 'real', ['maxkeys=']),
      ])
      for (const [joined, shown] of [
        [atFloor, '2000'],
        [unknown, 'unknown'],
      ] as const) {
        assert.equal(joined.code, 0, `${joined.stdout}\n${joined.stderr}`)
        assert.match(joined.stdout, new RegExp(`^pool-join: PREFLIGHT .* maxkeys=${shown}$`, 'm'))
        assert.doesNotMatch(joined.stdout, /^pool-join: REMEDIATE /m)
      }
    })
  })

  describe(
    'kovo-pool-sync keeps each registered node on its own entry',
    { concurrency: true },
    () => {
      it('ships only test-worker-9 its entry (0600), then reports converged; never sibling nodes', async t => {
        const sb = sandbox('sync')
        const repo = join(sb.dir, 'guardian')
        mkdirSync(repo)
        for (const args of [
          ['init', '-q', '-b', 'main'],
          ['commit', '-q', '--allow-empty', '-m', 'seed'],
        ])
          assert.equal(run('git', ['-C', repo, ...args], sb.env).code, 0)
        const registry = {
          nodes: [
            { name: 'local', interactive: true },
            { name: 'test-worker-8', host: 'test-worker-8', interactive: false },
            { name: NODE, host: NODE, interactive: false },
          ],
        }
        const env = { ...sb.env, KOVO_SYNC_REPO: repo, KOVO_COMPUTE_POOL: JSON.stringify(registry) }
        const sync = await runAsync(
          t,
          process.execPath,
          [POOL_SYNC, '--nodes', NODE, '--json'],
          env,
        )
        const res = JSON.parse(sync.stdout)
        assert.equal(res.nodes.length, 1, sync.stderr)
        assert.deepEqual(res.nodes[0].nodeRegistry, { state: 'synced', detail: 'missing' })
        assertOwnHeadlessRegistry(sb.remoteRegistry, sb.remoteHome)
        assert.doesNotMatch(readFileSync(sb.remoteRegistry, 'utf8'), /test-worker-8|"local"/)

        const check = await runAsync(
          t,
          process.execPath,
          [POOL_SYNC, '--nodes', NODE, '--json', '--check'],
          env,
        )
        assert.deepEqual(JSON.parse(check.stdout).nodes[0].nodeRegistry, {
          state: 'ok',
          detail: null,
        })
      })

      it('a node absent from the registry gets no registry file (skip), never a guessed entry', async t => {
        const sb = sandbox('sync-unregistered')
        const repo = join(sb.dir, 'guardian')
        mkdirSync(repo)
        for (const args of [
          ['init', '-q', '-b', 'main'],
          ['commit', '-q', '--allow-empty', '-m', 'seed'],
        ])
          assert.equal(run('git', ['-C', repo, ...args], sb.env).code, 0)
        const registry = {
          nodes: [{ name: 'test-worker-8', host: 'test-worker-8', interactive: false }],
        }
        const env = { ...sb.env, KOVO_SYNC_REPO: repo, KOVO_COMPUTE_POOL: JSON.stringify(registry) }
        const sync = await runAsync(
          t,
          process.execPath,
          [POOL_SYNC, '--nodes', NODE, '--json'],
          env,
        )
        assert.deepEqual(JSON.parse(sync.stdout).nodes[0].nodeRegistry, {
          state: 'skip',
          detail: 'not_provisioned',
        })
        assert.throws(() => statSync(sb.remoteRegistry), /ENOENT/)
      })
    },
  )

  describe(
    'compute-pool.json has one locked read-modify-write; pool-join step 3 holds the npm install lock',
    { concurrency: true },
    () => {
      const sleepMs = (ms: number) =>
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)

      it('pool-join upsert and writeNodeLifecycle racing a held write both land (no lost update)', async t => {
        const { updatePoolRegistry } = await import(
          pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-registry-write.mts')).href
        )
        const sb = sandbox('rmw')
        const poolConfig = join(sb.env.KOVO_STATE_DIR!, 'compute-pool.json')
        mkdirSync(sb.env.KOVO_STATE_DIR!, { recursive: true })
        const seed = {
          nodes: [
            { name: 'local', interactive: true },
            { name: 'test-worker-7', host: 'test-worker-7', interactive: false },
            { name: 'test-worker-8', host: 'test-worker-8', interactive: false },
          ],
        }
        writeFileSync(poolConfig, `${JSON.stringify(seed)}\n`)
        chmodSync(poolConfig, 0o640) // umask-independent: the writer keeps the registry's existing mode
        const writer = pathToFileURL(
          join(REPO_ROOT, 'scripts', 'lib', 'pool-registry-write.mts'),
        ).href
        const children: Promise<SpawnAsyncResult>[] = []
        // This process holds the registry lock with a stale read while both real writers start and block on it.
        updatePoolRegistry(poolConfig, (text: string | null) => {
          const opts = { cwd: REPO_ROOT, env: sb.env, signal: t.signal }
          const lifecycle = `const m = await import(${JSON.stringify(writer)}); m.writeNodeLifecycle('test-worker-7', 'draining')`
          children.push(
            spawnAsync(
              t,
              'bash',
              [POOL_JOIN, NODE, '--register-only', '--pool-config', poolConfig],
              opts,
            ),
            spawnAsync(t, process.execPath, ['--input-type=module', '-e', lifecycle], opts),
          )
          sleepMs(1500)
          const doc = JSON.parse(text!)
          doc.nodes[2].state = 'terminated'
          return { kind: 'write', text: `${JSON.stringify(doc, null, 2)}\n`, result: null }
        })
        for (const r of await Promise.all(children))
          assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
        const byName = new Map(
          JSON.parse(readFileSync(poolConfig, 'utf8')).nodes.map((n: { name: string }) => [
            n.name,
            n,
          ]),
        )
        assert.equal((byName.get('test-worker-8') as { state?: string }).state, 'terminated')
        assert.equal((byName.get('test-worker-7') as { state?: string }).state, 'draining')
        assert.ok(byName.has(NODE), 'the pool-join upsert survived')
        assert.equal(statSync(poolConfig).mode & 0o777, 0o640, 'the existing file mode is kept')
        assert.throws(
          () => statSync(`${poolConfig}.lock`),
          /ENOENT/,
          'the registry lock is released',
        )
      })

      it('step 3 waits while a peer holds kovo-sync-npm.lock, then installs and releases it', async t => {
        const { NPM_INSTALL_LOCK, REMOTE_DEPS_INSTALL_SH, ROOT_DEPS_STAMP } = await import(
          pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-sync-deps.mts')).href
        )
        assert.match(
          readFileSync(POOL_JOIN, 'utf8'),
          /\.REMOTE_DEPS_INSTALL_SH\)/,
          'pool-join splices it',
        )
        const sb = sandbox('npm-lock')
        const tree = join(sb.dir, 'checkout')
        gitRepo(tree, sb.env)
        mkdirSync(join(tree, 'worker'))
        writeFileSync(join(tree, 'package-lock.json'), '{"root":1}\n')
        writeFileSync(join(tree, 'worker', 'package-lock.json'), '{"worker":1}\n')
        const npmLog = join(sb.dir, 'npm.log')
        // npm + sandbox-dev stubs: record the call and materialize the tree npm ci would create.
        const stubBin = join(sb.dir, 'stub-bin')
        writeFileSync(
          join(stubBin, 'npm'),
          `#!/bin/sh\necho "$PWD $*" >>"${npmLog}"\nmkdir -p node_modules/just-bash\n`,
        )
        writeFileSync(join(stubBin, 'sandbox-dev'), '#!/bin/sh\nexec "$@"\n')
        for (const f of ['npm', 'sandbox-dev']) chmodSync(join(stubBin, f), 0o755)
        const lock = join(tree, '.git', NPM_INSTALL_LOCK)
        mkdirSync(lock) // a sync's detached `npm ci` holds the tree
        let settled = false
        const done = spawnAsync(t, 'bash', ['-c', `set -e\n${REMOTE_DEPS_INSTALL_SH}`], {
          cwd: tree,
          env: { ...sb.env, PATH: `${stubBin}:${sb.env.PATH}` },
          signal: t.signal,
        }).finally(() => (settled = true))
        await new Promise(r => setTimeout(r, 800))
        assert.equal(settled, false, 'still waiting on the held lock')
        assert.throws(() => statSync(npmLog), /ENOENT/, 'no npm ci while the peer holds the lock')
        rmSync(lock, { recursive: true })
        const r = await done
        assert.equal(r.status, 0, r.stderr)
        assert.match(r.stdout, /^npm=installed$/m)
        assert.match(r.stdout, /^worker_npm=installed$/m)
        const calls = readFileSync(npmLog, 'utf8').trim().split('\n')
        assert.equal(calls.length, 2, calls.join('\n'))
        assert.match(calls[1]!, /\/worker ci /)
        const sha = createHash('sha256').update('{"root":1}\n').digest('hex')
        assert.equal(readFileSync(join(tree, ROOT_DEPS_STAMP), 'utf8'), `${sha}\n`)
        assert.throws(() => statSync(lock), /ENOENT/, 'the install lock is released')
        // Re-run: both stamps match, so nothing installs (the lock is taken and released around the check).
        const again = spawnSync('bash', ['-c', `set -e\n${REMOTE_DEPS_INSTALL_SH}`], {
          cwd: tree,
          env: { ...sb.env, PATH: `${stubBin}:${sb.env.PATH}` },
          encoding: 'utf8',
        })
        assert.equal(again.status, 0, again.stderr)
        assert.match(again.stdout, /^npm=skip\nworker_npm=skip$/m)
        assert.equal(readFileSync(npmLog, 'utf8').trim().split('\n').length, 2)
        assert.throws(() => statSync(lock), /ENOENT/)
      })
    },
  )

  // kovo-pool-sync's coordinator worker-deps repair (`buildWorkerDepsScript`) must never run `npm ci --prefix worker`
  // beside a peer install that holds the shared `NPM_INSTALL_LOCK` (sync-remote-main's detached `(cd worker && npm ci)`).
  // The real generated script runs under sh against a scratch checkout; PATH shims (`$HOME/.local/bin`, which the
  // script's own PATH prefix puts first) stand in for `npm` / `sandbox-dev` and record whether the peer was still
  // installing when the repair's install started. (QA proof test; folded here, the tooling-test cap forbids a new
  // spawning scripts-only file.)
  describe(
    'kovo-pool-sync worker-deps repair takes the shared install lock',
    { concurrency: true },
    async () => {
      const PEER_HOLD_MS = 1500
      const { NPM_INSTALL_LOCK } = await import(
        pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-sync-deps.mts')).href
      )
      const { buildWorkerDepsScript } = await import(pathToFileURL(POOL_SYNC).href)

      function scratch() {
        const root = mkdtempSync(join(tmpdir(), 'kovo-worker-deps-lock-'))
        const home = join(root, 'home')
        const repo = join(root, 'repo')
        const bin = join(home, '.local', 'bin')
        const peerMarker = join(root, 'peer-installing')
        const log = join(root, 'npm-calls.log')
        mkdirSync(bin, { recursive: true })
        mkdirSync(join(repo, 'worker'), { recursive: true })
        writeFileSync(join(repo, 'worker', 'package-lock.json'), '{"lockfileVersion":3}\n')
        spawnSync('git', ['init', '-q', repo], { encoding: 'utf8' })
        writeFileSync(
          join(bin, 'npm'),
          `#!/bin/sh\nif [ -e ${JSON.stringify(peerMarker)} ]; then echo peer_running >>${JSON.stringify(log)}; ` +
            `else echo peer_idle >>${JSON.stringify(log)}; fi\nmkdir -p worker/node_modules/just-bash\n`,
        )
        writeFileSync(join(bin, 'sandbox-dev'), '#!/bin/sh\nexec "$@"\n')
        chmodSync(join(bin, 'npm'), 0o755)
        chmodSync(join(bin, 'sandbox-dev'), 0o755)
        return { root, home, repo, peerMarker, log, lock: join(repo, '.git', NPM_INSTALL_LOCK) }
      }

      const runRepair = async (
        t: TestContext,
        s: ReturnType<typeof scratch>,
      ): Promise<number | null> =>
        (
          await spawnAsync(t, 'sh', ['-c', buildWorkerDepsScript({ dir: s.repo })], {
            cwd: s.root,
            env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: s.home },
            signal: t.signal,
          })
        ).status

      it('waits for the shared install lock held by a detached sync npm ci', async t => {
        const s = scratch()
        try {
          // Peer = sync-remote-main's detached worker install: holds the lock and is mid `npm ci` in worker/.
          mkdirSync(s.lock)
          writeFileSync(s.peerMarker, '')
          const release = setTimeout(() => {
            rmSync(s.peerMarker)
            rmSync(s.lock, { recursive: true })
          }, PEER_HOLD_MS)
          const code = await runRepair(t, s)
          clearTimeout(release)
          assert.equal(code, 0)
          const calls = readFileSync(s.log, 'utf8').trim().split('\n')
          assert.deepEqual(
            calls.filter(c => c === 'peer_running'),
            [],
            'repair started npm ci --prefix worker while the peer install still held NPM_INSTALL_LOCK',
          )
        } finally {
          rmSync(s.root, { recursive: true, force: true })
        }
      })

      it('clean twin: with no peer install the repair installs, verifies the sentinel, and stamps the lockfile', async t => {
        const s = scratch()
        try {
          assert.equal(await runRepair(t, s), 0)
          assert.deepEqual(readFileSync(s.log, 'utf8').trim().split('\n'), ['peer_idle'])
          assert.ok(
            statSync(join(s.repo, 'worker', 'node_modules', '.kovo-worker-lock.sha256')).isFile(),
          )
          assert.throws(
            () => statSync(s.lock),
            /ENOENT/,
            'repair must not leave the shared install lock behind',
          )
        } finally {
          rmSync(s.root, { recursive: true, force: true })
        }
      })
    },
  )
})
