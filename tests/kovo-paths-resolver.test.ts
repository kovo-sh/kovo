/**
 * kovo-paths: the one Kovo layout contract (scripts/lib/kovo-paths.mts + kovo-paths.sh + pool-registry `layout`).
 * Rung-1 (<5s, hermetic): registry schema, the single precedence (flag > node.layout > executing-node KOVO_*_DIR >
 * canonical), the remote prelude executed by a real `sh`, the executing-node job worktree binding, and real-process
 * runs of kovo-paths.sh and pool-join.sh (--register-only re-join keeps a custom layout; no SSH anywhere).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => import(pathToFileURL(join(REPO_ROOT, 'scripts', ...f.split('/'))).href)
const paths = await lib('lib/kovo-paths.mts')
const registry = await lib('lib/pool-registry.mts')
const worktree = await lib('lib/pool-remote-worktree.mts')
const { resolveKovoTmpDir } = await lib('lib/kovo-tmpdir.mjs')
const dispatch = await lib('kovo-dispatch.mjs')
const syncMain = await lib('sync-remote-main.mjs')
const poolSync = await lib('kovo-pool-sync.mjs')
const kvm = await lib('pool-kvm-run.mjs')

const ROOT = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-paths-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}
const load = (nodes: unknown, warn: (m: string) => void = () => {}) =>
  registry.loadPoolConfig({ env: { KOVO_COMPUTE_POOL: JSON.stringify(nodes) }, warn })
const sh = (script: string, env: Record<string, string>, cwd = ROOT) =>
  spawnSync('sh', ['-c', script], {
    cwd,
    env: { PATH: String(process.env.PATH), ...env },
    encoding: 'utf8',
  })

describe('pool-registry layout schema', () => {
  it('maps legacy repoDir to layout.repo, allows layout on local, keeps arch/kvm/poolNodeName, ssh = host', () => {
    const [local, w1, w2] = load([
      { name: 'local', layout: { state: '/srv/state' } },
      {
        name: 'w1',
        ssh: 'lab-w1',
        repoDir: '/srv/w1/repo',
        arch: 'x86_64',
        kvm: true,
        poolNodeName: 'w1-id',
      },
      { name: 'w2', repoDir: '~/r', layout: { repo: '~/r', tmp: '/scratch' } },
    ])
    assert.deepEqual(local, {
      name: 'local',
      local: true,
      interactive: true,
      layout: { state: '/srv/state' },
    })
    assert.deepEqual(w1, {
      name: 'w1',
      local: false,
      host: 'lab-w1',
      interactive: false,
      layout: { repo: '/srv/w1/repo' },
      arch: 'x86_64',
      kvm: true,
      poolNodeName: 'w1-id',
    })
    assert.deepEqual(w2.layout, { repo: '~/r', tmp: '/scratch' })
    assert.equal('repoDir' in w1, false, 'normalized nodes carry layout.repo only')
  })

  it('rejects unknown layout keys, unsafe dirs, repoDir/layout conflicts, bad arch/kvm/ssh; warns on unknown keys', () => {
    for (const [bad, re] of [
      [{ name: 'w', layout: { repos: '/x' } }, /unknown layout key "repos"/],
      [{ name: 'w', layout: { tmp: 'relative' } }, /invalid remote repo dir/],
      [{ name: 'w', layout: { data: '/a/../b' } }, /invalid remote repo dir/],
      [{ name: 'w', layout: ['/x'] }, /layout must be an object/],
      [{ name: 'w', repoDir: '/a', layout: { repo: '/b' } }, /conflicts with layout.repo/],
      [{ name: 'w', arch: 'sparc' }, /arch must be one of/],
      [{ name: 'w', kvm: 'yes' }, /kvm must be a boolean/],
      [{ name: 'w', host: 'a', ssh: 'b' }, /different aliases/],
      [{ name: 'w', poolNodeName: 'bad name' }, /invalid poolNodeName/],
    ] as const) {
      assert.throws(() => load([bad]), re, JSON.stringify(bad))
    }
    const warnings: string[] = []
    load([{ name: 'w', owner: 'ops' }], m => warnings.push(m))
    assert.deepEqual(warnings, ['compute pool node "w": unknown key "owner" ignored'])
    const parked = [{ name: 'w', disabled: true, layout: { repo: '/p' } }, 'x']
    assert.deepEqual(
      load(parked).map((n: { name: string }) => n.name),
      ['x'],
    )
    const all = registry.loadPoolConfig({
      env: { KOVO_COMPUTE_POOL: JSON.stringify(parked) },
      includeDisabled: true,
    })
    assert.deepEqual(all[0].layout, { repo: '/p' })
  })
})

describe('kovo-paths precedence: flag > node.layout > executing-node KOVO_*_DIR > canonical', () => {
  it('resolveLocalPath applies every layer in order, absolute', () => {
    const home = '/h'
    const node = { layout: { data: '~/node-data' } }
    const env = { HOME: home, KOVO_DATA_DIR: '/env-data' }
    assert.equal(paths.resolveLocalPath('data', { flag: '/flag', node, env }), '/flag')
    assert.equal(paths.resolveLocalPath('data', { node, env }), '/h/node-data')
    assert.equal(paths.resolveLocalPath('data', { node: null, env }), '/env-data')
    assert.equal(
      paths.resolveLocalPath('data', { node: null, env: { HOME: home } }),
      '/h/guardian-data',
    )
    for (const key of registry.LAYOUT_KEYS) {
      const dir = paths.resolveLocalPath(key, { node: null, env: { HOME: home } })
      assert.equal(dir, paths.expandHome(paths.CANONICAL_LAYOUT[key], home), key)
    }
    assert.equal(registry.poolConfigPath({ HOME: home }), '/h/.config/kovo/compute-pool.json')
  })

  it('remote dirs: flag > layout > lab-root sibling of a relocated repo > canonical; repo adds KOVO_REMOTE_REPO_DIR', () => {
    const relocated = { layout: { repo: '/srv/lab/repo' } }
    assert.equal(paths.remoteLayoutDir(relocated, 'foundry'), '/srv/lab/foundry')
    assert.equal(paths.remoteLayoutDir(relocated, 'worktrees'), '/srv/lab/worktrees')
    assert.equal(paths.remoteLayoutDir(relocated, 'data'), '~/guardian-data')
    assert.equal(
      paths.remoteLayoutDir({ layout: { foundry: '/f' } }, 'foundry', '~/flag'),
      '~/flag',
    )
    assert.equal(paths.remoteLayoutDir({}, 'foundry'), '~/guardian-lab/foundry')
    const nodes = load([
      'local',
      { name: 'w1', host: 'lab-w1', layout: { repo: '/srv/w1', tmp: '/t' }, poolNodeName: 'w1-id' },
    ])
    const loadPool = () => nodes
    const t = paths.resolveRemoteTarget({
      host: 'lab-w1',
      nodeName: null,
      remoteRepoDir: null,
      env: {},
      loadPool,
    })
    assert.deepEqual(t, {
      repoDir: '/srv/w1',
      nodeName: 'w1-id',
      layout: { repo: '/srv/w1', tmp: '/t' },
    })
    const adhoc = paths.resolveRemoteTarget({
      host: 'adhoc',
      nodeName: null,
      remoteRepoDir: null,
      env: { KOVO_REMOTE_REPO_DIR: '~/env-repo' },
      loadPool,
    })
    assert.deepEqual(adhoc, {
      repoDir: '~/env-repo',
      nodeName: 'adhoc',
      layout: { repo: '~/env-repo' },
    })
  })
})

describe('remotePrelude executed by a real sh', () => {
  it('exports KOVO_POOL_NODE + job kind, PATH, TMPDIR=$KOVO_TMPDIR, and only the pinned layout dirs', () => {
    const home = fresh('home')
    const lines = paths.remotePrelude({
      nodeName: 'kovo-worker-2',
      jobKind: 'merge-gate',
      layout: { repo: '~/r', warmFarm: '/wf', vmCache: '~/vm' },
    })
    assert.ok(
      lines.includes(
        "export KOVO_POOL_NODE='kovo-worker-2' KOVO_POOL_REMOTE=1 KOVO_POOL_JOB_KIND=merge-gate",
      ),
    )
    const probe =
      'echo "$KOVO_POOL_NODE|$KOVO_POOL_JOB_KIND|$KOVO_REPO_DIR|$KOVO_TMPDIR|$TMPDIR|$WARM_FARM_DIR|' +
      '$KOVO_RELEASE_VM_CACHE|${KOVO_DATA_DIR-unset}|${PATH%%:*}"'
    const r = sh(['set -eu', ...lines, probe].join('\n'), { HOME: home })
    assert.equal(r.status, 0, r.stderr)
    const tmp = `${home}/.cache/kovo/tmp`
    assert.equal(
      r.stdout.trim(),
      `kovo-worker-2|merge-gate|${home}/r|${tmp}|${tmp}|/wf|${home}/vm|unset|${home}/.local/bin`,
    )
    const own = sh(
      [...paths.remotePrelude({ nodeName: 'w', jobKind: null, layout: {} }), 'echo "$TMPDIR"'].join(
        '\n',
      ),
      {
        HOME: home,
        KOVO_TMPDIR: '/node/own/tmp',
      },
    )
    assert.equal(
      own.stdout.trim(),
      '/node/own/tmp',
      'unpinned tmp = the executing node KOVO_TMPDIR',
    )
    const unplaced = sh(
      paths.remotePrelude({ nodeName: null, jobKind: null, layout: {} }).join('\n'),
      { HOME: home },
    )
    assert.notEqual(unplaced.status, 0, 'an unplaced script fails closed without KOVO_POOL_NODE')
    assert.match(unplaced.stderr, /KOVO_POOL_NODE unset/)
    assert.throws(
      () => paths.remotePrelude({ nodeName: 'a b', jobKind: null, layout: {} }),
      /invalid pool node name/,
    )
  })
})

describe('executing-node job worktree (kovo-dispatch never ships a coordinator path to a pool node)', () => {
  it('the job command binds --local-worktree to $PWD on a pool node and to the coordinator path locally', () => {
    const bin = fresh('bin')
    writeFileSync(
      join(bin, 'node'),
      '#!/bin/sh\nshift\nfor a in "$@"; do printf "%s\\n" "$a"; done\n',
    )
    chmodSync(join(bin, 'node'), 0o755)
    const cmd = dispatch.buildJobCommand({
      stream: 's',
      mode: 'implement',
      model: 'opus',
      baseSha: 'a'.repeat(40),
      localWorktree: '/coordinator/worktrees/s',
      promptB64: 'eA==',
    })
    const remoteCwd = fresh('remote-wt')
    const argvOn = (remote: string, cwd: string) => {
      const r = spawnSync('bash', ['-c', cmd], {
        cwd,
        encoding: 'utf8',
        env: {
          PATH: `${bin}:${process.env.PATH}`,
          HOME: fresh('h'),
          KOVO_POOL_REMOTE: remote,
          KOVO_DISPATCH_CLAUDE_BIN: 'x',
        },
      })
      assert.equal(r.status, 0, r.stderr)
      const argv = r.stdout.trim().split('\n')
      return argv[argv.indexOf('--local-worktree') + 1]
    }
    assert.equal(argvOn('1', remoteCwd), remoteCwd)
    assert.equal(argvOn('0', remoteCwd), '/coordinator/worktrees/s')
    assert.ok(
      !cmd.includes("'--local-worktree' '/coordinator"),
      'the coordinator path is never a literal argv word',
    )
    assert.throws(() => worktree.jobWorktreeShellLine('relative/wt'), /must be absolute/)
  })
})

describe('registry-aware callers (resolved after placement / per node)', () => {
  const nodes = [
    'local',
    {
      name: 'w1',
      host: 'lab-w1',
      layout: { repo: '/srv/lab/repo', tmp: '/scratch', data: '/srv/data' },
    },
    { name: 'w2', arch: 'aarch64' },
    { name: 'w3', kvm: false },
    { name: 'w4' },
  ]
  const env = { KOVO_COMPUTE_POOL: JSON.stringify(nodes), HOME: '/nonexistent' }

  it('sync-remote-main --host reads the registry layout (repo + bundle staging tmp)', () => {
    assert.deepEqual(syncMain.resolveTargets(syncMain.parseArgs(['--host', 'lab-w1']), { env }), [
      { name: 'w1', host: 'lab-w1', repoDir: '/srv/lab/repo', tmpDir: '/scratch' },
    ])
    assert.deepEqual(syncMain.resolveTargets(syncMain.parseArgs(['--host', 'adhoc']), { env }), [
      { name: 'adhoc', host: 'adhoc', repoDir: '~/guardian-lab/repo' },
    ])
    const q = syncMain.buildQueryScript({ repoDir: '/r', branch: 'main', tmpDir: '/scratch' })
    assert.match(q, /T='\/scratch'; mkdir -p "\$T" && echo "TMP=\$T"/)
    assert.equal(
      syncMain.parseQuery('REPO=ok\nSHA=none\nTMP=/a/../b\n').tmpDir,
      null,
      'unsafe tmp dir fails closed',
    )
  })

  it('kovo-pool-sync --nodes still consults the registry for layout and ssh alias', () => {
    const opts = poolSync.parseArgs(['--nodes', 'w1,w4=box4'])
    const { nodes: targets } = poolSync.resolveNodes(opts, { env })
    assert.deepEqual(targets, [
      {
        name: 'w1',
        host: 'lab-w1',
        repoDir: '/srv/lab/repo',
        foundryDir: '/srv/lab/foundry',
        dataDir: '/srv/data',
        tmpDir: '/scratch',
      },
      {
        name: 'w4',
        host: 'box4',
        repoDir: '~/guardian-lab/repo',
        foundryDir: '~/guardian-lab/foundry',
        dataDir: '~/guardian-data',
      },
    ])
  })

  it('pool-kvm-run filters kvm/arch and resolves the foundry for the placed node', () => {
    const pool = load(nodes)
    assert.deepEqual(
      kvm.headlessCandidates(pool).map((n: { name: string }) => n.name),
      ['w1', 'w4'],
    )
    const plan = kvm.planKvmRun(kvm.parseArgs(['oss-dogfood', '--', '--t']), {
      env: {},
      loadPool: () => pool,
    })
    assert.equal(
      plan.cmds.w1,
      `bash '/srv/lab/foundry'/scripts/oss-dogfood-vm.sh --kovo-repo "$PWD" '--t'`,
    )
    assert.equal(
      plan.cmds.w4,
      `bash "$HOME"/'guardian-lab/foundry'/scripts/oss-dogfood-vm.sh --kovo-repo "$PWD" '--t'`,
    )
    const pinned = kvm.buildKvmCommand('oss-dogfood', [], {
      node: pool[1],
      env: { KOVO_REMOTE_FOUNDRY_DIR: '/f' },
    })
    assert.equal(pinned, `bash '/f'/scripts/oss-dogfood-vm.sh --kovo-repo "$PWD"`)
  })
})

describe('real-process: kovo-paths.sh + pool-join re-join', () => {
  it('kovo_path resolves a registry node layout and fails closed (no output) on a bad key or registry', () => {
    const dir = fresh('reg')
    const reg = join(dir, 'compute-pool.json')
    writeFileSync(
      reg,
      JSON.stringify({ nodes: ['local', { name: 'w9', layout: { repo: '/srv/w9/repo' } }] }),
    )
    const kp = (args: string) =>
      spawnSync('bash', ['-c', `source scripts/lib/kovo-paths.sh && kovo_path ${args}`], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: { PATH: String(process.env.PATH), HOME: '/home/node' },
      })
    assert.equal(kp(`foundry --node w9 --pool-config ${reg}`).stdout, '/srv/w9/foundry\n')
    assert.equal(
      kp(`repo --node fresh --pool-config ${join(dir, 'absent.json')}`).stdout,
      '~/guardian-lab/repo\n',
    )
    assert.equal(kp('tmp').stdout, '/home/node/.cache/kovo/tmp\n')
    const bad = kp(`nope --node w9 --pool-config ${reg}`)
    assert.equal(bad.status, 1)
    assert.equal(bad.stdout, '')
    writeFileSync(reg, '{"nodes": [')
    const corrupt = kp(`repo --node w9 --pool-config ${reg}`)
    assert.deepEqual([corrupt.status, corrupt.stdout], [1, ''])
    assert.match(corrupt.stderr, /kovo-paths: unresolved/)
  })

  it('pool-join --register-only re-join keeps a custom layout (no repoDir clobber) and plans with it', () => {
    const dir = fresh('join')
    const reg = join(dir, 'compute-pool.json')
    const entry = {
      name: 'kovo-worker-7',
      host: 'old',
      layout: { repo: '/srv/k7/repo', data: '/srv/k7/data' },
    }
    writeFileSync(reg, JSON.stringify({ nodes: ['local', entry] }))
    const env = { ...process.env, KOVO_SSH_BIN: '/bin/false', KOVO_STATE_DIR: dir }
    const run = (...args: string[]) =>
      spawnSync('bash', ['scripts/pool-join.sh', 'kovo-worker-7', '--pool-config', reg, ...args], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env,
      })
    const plan = run('--dry-run')
    assert.equal(plan.status, 0, plan.stderr)
    assert.match(
      plan.stdout,
      /mkdir\+chmod 700 \/srv\/k7\/repo \/srv\/k7\/foundry \/srv\/k7\/data\/credentials/,
    )
    const r = run('--register-only')
    assert.equal(r.status, 0, r.stderr)
    const saved = JSON.parse(readFileSync(reg, 'utf8')).nodes[1]
    assert.deepEqual(saved, { ...entry, host: 'kovo-worker-7', interactive: false })
  })
})
