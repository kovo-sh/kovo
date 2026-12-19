/**
 * kovo-pool-sync.mjs: one-command stateless pool synchronizer.
 * Hermetic: real temp git repos and a real product Store, but `ssh`/`scp` are in-process shims that run the
 * remote script with `sh -c` against temp "remote" clones, and `docker` is a fake on PATH. Zero SSH, $0.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Store } from '../src/server/store.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const ps = await import(pathToFileURL(SCRIPT).href)

const ROOT = mkdtempSync(join(tmpdir(), 'kovo-pool-sync-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}

// Hermetic: the runner's KOVO_STATE_DIR (runtime-profile.ts) or a shell KOVO_COMPUTE_POOL would outrank the
// fixtures' pool sources once merged into remoteEnv (which the CLI cases spread over fx.env).
const { KOVO_COMPUTE_POOL: _pool, KOVO_STATE_DIR: _state, ...AMBIENT_ENV } = process.env
const GIT_ENV = {
  ...AMBIENT_ENV,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim()
function commit(repo: string, file: string, body: string) {
  mkdirSync(dirname(join(repo, file)), { recursive: true })
  writeFileSync(join(repo, file), body)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', `edit ${file}`)
  return git(repo, 'rev-parse', 'HEAD')
}
const writeExec = (path: string, body: string) => {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

type Call = { cmd: string; args: string[]; input?: string }
type RunResult = { code: number | null; stdout: string; stderr: string }

/**
 * Local guardian + foundry repos on main, "remote" clones (guardian attached, foundry detached), a fake docker
 * whose image label lives in a file, and a fixture worker-source-hash.sh that "builds" by writing that label.
 */
function fixture({
  remoteBehind = false,
  imageLabel = 'target' as 'target' | 'stale' | 'none',
} = {}) {
  const dir = fresh('fx')
  const home = join(dir, 'home')
  mkdirSync(home)
  const labelFile = join(dir, 'docker-label')
  const fakeBin = join(dir, 'bin')
  mkdirSync(fakeBin)
  writeExec(
    join(fakeBin, 'docker'),
    [
      '#!/bin/sh',
      '[ "$1" = image ] && [ -s "$FAKE_DOCKER_LABEL_FILE" ] && exec cat "$FAKE_DOCKER_LABEL_FILE"',
      'echo "Error: No such image" >&2',
      'exit 1',
      '',
    ].join('\n'),
  )
  const guardian = join(dir, 'local-guardian')
  const foundry = join(dir, 'local-foundry')
  for (const r of [guardian, foundry]) git(dir, 'init', '-q', '-b', 'main', r)
  commit(
    guardian,
    'scripts/worker-source-hash.sh',
    '#!/bin/sh\ngit rev-parse HEAD:worker > "$FAKE_DOCKER_LABEL_FILE"\n',
  )
  const oldG = commit(guardian, 'worker/index.ts', 'v1\n')
  const oldF = commit(foundry, 'README.md', 'f1\n')
  const remote = join(dir, 'remote')
  mkdirSync(remote)
  // A real node has a $HOME: the checkout-entry primitive fails closed when it does not resolve.
  mkdirSync(join(dir, 'remote-home'))
  git(remote, 'clone', '-q', guardian, join(remote, 'repo'))
  git(remote, 'clone', '-q', foundry, join(remote, 'foundry'))
  git(join(remote, 'foundry'), 'checkout', '-q', '--detach')
  // The remote creds program imports the product from `<repoDir>/src`: point it at this checkout.
  symlinkSync(join(REPO_ROOT, 'src'), join(remote, 'repo', 'src'))
  const g = remoteBehind ? commit(guardian, 'worker/index.ts', 'v2\n') : oldG
  const f = remoteBehind ? commit(foundry, 'README.md', 'f2\n') : oldF
  const label =
    imageLabel === 'target'
      ? git(guardian, 'rev-parse', `${g}:worker`)
      : imageLabel === 'stale'
        ? 'f'.repeat(40)
        : ''
  if (label) writeFileSync(labelFile, `${label}\n`)
  const poolFile = join(dir, 'pool.json')
  writeFileSync(
    poolFile,
    JSON.stringify({ nodes: ['local', { name: 'w1', repoDir: join(remote, 'repo') }] }),
  )
  const env = {
    ...AMBIENT_ENV,
    HOME: home,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_POOL_CONFIG: poolFile,
    KOVO_FOUNDRY_DIR: foundry,
    KOVO_SYNC_REPO: guardian,
    KOVO_SSH_BIN: 'ssh',
    KOVO_SCP_BIN: 'scp',
  }
  const remoteEnv = {
    ...GIT_ENV,
    HOME: join(dir, 'remote-home'),
    PATH: `${fakeBin}:${process.env.PATH}`,
    FAKE_DOCKER_LABEL_FILE: labelFile,
    // The gate runner's compile cache (when set) keeps the remote creds program's product import warm.
    ...(process.env.NODE_COMPILE_CACHE
      ? { NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE }
      : {}),
  }
  const calls: Call[] = []
  const run = async (
    cmd: string,
    args: string[],
    o: { input?: string } = {},
  ): Promise<RunResult> => {
    calls.push({ cmd, args, input: o.input })
    if (cmd === 'ssh') {
      if (args.includes('-O')) return { code: 0, stdout: '', stderr: '' }
      return ps.spawnRun('sh', ['-c', args[args.indexOf('--') + 2]], {
        env: remoteEnv,
        input: o.input,
      })
    }
    if (cmd === 'scp') {
      const [src, dst] = args.slice(-2)
      copyFileSync(src, dst.slice(dst.indexOf(':') + 1))
      return { code: 0, stdout: '', stderr: '' }
    }
    return ps.spawnRun(cmd, args, { env: GIT_ENV })
  }
  return {
    dir,
    home,
    guardian,
    foundry,
    remote,
    g,
    f,
    oldG,
    oldF,
    env,
    remoteEnv,
    calls,
    run,
    fakeBin,
    labelFile,
  }
}

const opts = (argv: string[]) => ps.parseArgs(argv)

describe('kovo-pool-sync: args and node discovery', () => {
  it('parses flags and validates --nodes', () => {
    const o = opts([
      '--nodes',
      'kovo-worker-1, kovo-worker-2',
      '--check',
      '--with-creds',
      '--with-image',
      '--json',
    ])
    assert.deepEqual(o.nodes, [
      { name: 'kovo-worker-1', host: 'kovo-worker-1' },
      { name: 'kovo-worker-2', host: 'kovo-worker-2' },
    ])
    assert.equal(o.check && o.withCreds && o.withImage && o.json, true)
    assert.throws(() => opts(['--nodes', 'a;rm -rf']), /invalid --nodes/)
    assert.throws(() => opts(['--bogus']), /Unknown option/)
    for (const bad of ['w1=', '=host', 'w1=a=b', 'w1=a;b'])
      assert.throws(() => opts(['--nodes', bad]), /invalid --nodes/, bad)
    assert.throws(() => opts(['--remote-data-dir', 'rel/path']), /invalid remote repo dir/)
  })

  it('--nodes overrides pool.json; pool.json is parsed with the compute-pool schema and skips local', () => {
    const fx = fixture()
    const fromFile = ps.resolveNodes(opts([]), { env: fx.env }).nodes
    assert.deepEqual(
      fromFile.map((n: { name: string; foundryDir: string }) => [n.name, n.foundryDir]),
      [['w1', join(fx.remote, 'foundry')]],
    )
    const explicit = ps.resolveNodes(opts(['--nodes', 'local,kovo-worker-3']), {
      env: fx.env,
    }).nodes
    assert.deepEqual(
      explicit.map((n: { host: string; repoDir: string }) => [n.host, n.repoDir]),
      [['kovo-worker-3', '~/guardian-lab/repo']],
    )
    assert.throws(
      () =>
        ps.resolveNodes(opts([]), {
          env: { ...fx.env, KOVO_POOL_CONFIG: join(fx.dir, 'nope.json') },
        }),
      /does not exist/,
    )
  })

  it('--nodes accepts name=host: the node keeps its pool name and ssh targets the host alias', () => {
    const fx = fixture()
    const { nodes, warnings } = ps.resolveNodes(opts(['--nodes', 'w1=kovo-worker-1.lan,w2']), {
      env: fx.env,
    })
    assert.deepEqual(
      nodes.map((n: { name: string; host: string }) => [n.name, n.host]),
      [
        ['w1', 'kovo-worker-1.lan'],
        ['w2', 'w2'],
      ],
    )
    assert.deepEqual(warnings, [])
  })

  it('a legacy pool.json never shadows compute-pool.json / KOVO_COMPUTE_POOL; alone it is read with a warning', () => {
    const stateDir = fresh('state')
    const legacy = join(stateDir, 'pool.json')
    writeFileSync(legacy, JSON.stringify({ nodes: [{ name: 'legacy-w', host: 'legacy-host' }] }))
    const env = { HOME: fresh('home'), KOVO_STATE_DIR: stateDir }
    const names = (e: Record<string, string>) => {
      const r = ps.resolveNodes(opts([]), { env: e })
      return [r.nodes.map((n: { name: string }) => n.name), r.warnings]
    }
    const [alone, aloneWarn] = names(env)
    assert.deepEqual(alone, ['legacy-w'])
    assert.match(
      aloneWarn[0],
      /legacy .*pool\.json is deprecated: rename it to .*compute-pool\.json/,
    )

    const [fromEnv, envWarn] = names({ ...env, KOVO_COMPUTE_POOL: 'local,registry-w' })
    assert.deepEqual(fromEnv, ['registry-w'])
    assert.match(envWarn[0], /pool\.json ignored: KOVO_COMPUTE_POOL is the pool registry/)

    writeFileSync(join(stateDir, 'compute-pool.json'), JSON.stringify(['local', 'file-w']))
    const [fromFile, fileWarn] = names(env)
    assert.deepEqual(fromFile, ['file-w'])
    assert.match(fileWarn[0], /pool\.json ignored: .*compute-pool\.json is the pool registry/)

    rmSync(legacy)
    assert.deepEqual(names(env), [['file-w'], []])
  })

  it('discovers the local foundry at <repo>/foundry, then the repo sibling, then the home layouts', () => {
    const lab = fresh('lab')
    const repo = join(lab, 'repo')
    const home = join(lab, 'home')
    const gitDir = (d: string) => mkdirSync(join(d, '.git'), { recursive: true })
    assert.equal(ps.localFoundryRoot({}, home, repo), null)
    gitDir(join(home, 'foundry'))
    assert.equal(ps.localFoundryRoot({}, home, repo), join(home, 'foundry'))
    gitDir(join(lab, 'foundry'))
    assert.equal(ps.localFoundryRoot({}, home, repo), join(lab, 'foundry'))
    gitDir(join(repo, 'foundry'))
    assert.equal(ps.localFoundryRoot({}, home, repo), join(repo, 'foundry'))
    assert.equal(ps.localFoundryRoot({ KOVO_FOUNDRY_DIR: '/x/f' }, home, repo), '/x/f')
  })
})

describe('kovo-pool-sync: --check', { concurrency: true }, () => {
  it('reports converged (exit 0) with zero writes, every ssh call on the ~/.cache/kovo ControlMaster', async () => {
    const fx = fixture()
    const res = await ps.poolSync(opts(['--check']), { env: fx.env, run: fx.run })
    assert.equal(res.exitCode, 0)
    const [n] = res.nodes
    assert.deepEqual(
      [n.status, n.guardian.state, n.foundry.state, n.image.state],
      ['converged', 'ok', 'ok', 'ok'],
    )
    const remoteCalls = fx.calls.filter(c => c.cmd === 'ssh' || c.cmd === 'scp')
    assert.equal(remoteCalls.filter(c => c.cmd === 'scp').length, 0)
    for (const c of remoteCalls) {
      const cp = c.args.find(a => a.startsWith('ControlPath='))
      assert.equal(cp, `ControlPath=${join(fx.home, '.cache', 'kovo', 'ssh-cm-%r@%h:%p')}`)
      assert.ok(c.args.includes('ControlMaster=auto'))
    }
    assert.ok(
      remoteCalls.some(c => c.args.includes('-O') && c.args.includes('exit')),
      'master closed at end of run',
    )
  })

  it('detects repo + image drift (exit 1) and leaves the remote untouched', async () => {
    const fx = fixture({ remoteBehind: true, imageLabel: 'none' })
    const res = await ps.poolSync(opts(['--check']), { env: fx.env, run: fx.run })
    assert.equal(res.exitCode, 1)
    const [n] = res.nodes
    assert.deepEqual(
      [n.status, n.guardian.state, n.foundry.state, n.image.state],
      ['drifted', 'drift', 'drift', 'missing'],
    )
    assert.equal(git(join(fx.remote, 'repo'), 'rev-parse', 'HEAD'), fx.oldG)
    assert.equal(git(join(fx.remote, 'foundry'), 'rev-parse', 'HEAD'), fx.oldF)
    assert.equal(existsSync(fx.labelFile), false, 'check never builds')
  })
})

describe('kovo-pool-sync: sync mode', { concurrency: true }, () => {
  it('fast-forwards attached + detached checkouts, rebuilds a stale image, and is idempotent', async () => {
    const fx = fixture({ remoteBehind: true, imageLabel: 'stale' })
    const res = await ps.poolSync(opts(['--with-image']), { env: fx.env, run: fx.run })
    const [n] = res.nodes
    assert.deepEqual(
      [n.guardian.state, n.foundry.state, n.image.state, n.status, res.exitCode],
      ['synced', 'synced', 'rebuilt', 'synced', 0],
      JSON.stringify(n),
    )
    assert.equal(git(join(fx.remote, 'repo'), 'rev-parse', 'HEAD'), fx.g)
    assert.equal(git(join(fx.remote, 'foundry'), 'rev-parse', 'HEAD'), fx.f)
    assert.equal(git(join(fx.remote, 'foundry'), 'rev-parse', 'refs/heads/main'), fx.f)
    for (const c of fx.calls.filter(x => x.cmd === 'scp'))
      assert.ok(c.args.includes('ControlMaster=auto'), 'bundle scp rides the master')
    const bundles = fx.calls.filter(c => c.args.includes('bundle') && c.args.includes('create')) // may run under nice/ionice
    assert.ok(
      bundles.length >= 2 &&
        bundles.every(c => c.args.some(a => a.startsWith(join(fx.home, '.cache', 'kovo', 'tmp')))),
    )
    const again = await ps.poolSync(opts([]), { env: fx.env, run: fx.run })
    assert.deepEqual([again.nodes[0].status, again.exitCode], ['converged', 0])
  })

  it('without --with-image a stale image stays drifted (exit 1) and nothing is built', async () => {
    const fx = fixture({ imageLabel: 'stale' })
    const res = await ps.poolSync(opts([]), { env: fx.env, run: fx.run })
    assert.deepEqual(
      [res.nodes[0].image.state, res.nodes[0].status, res.exitCode],
      ['stale', 'drifted', 1],
    )
  })
})

// Each case owns its fixture() dir and passes env/run explicitly; the remote creds programs are async children.
describe('kovo-pool-sync: credential mirror', { concurrency: true }, () => {
  const CANARY = 'sk-or-v1-canary0123456789abcdef'
  const PAT_CANARY = 'ghp_patcanary0123456789abcdef'

  async function localData(dir: string) {
    const dataDir = join(dir, 'local-data')
    const storage = new Store(dataDir, { autoRecover: false })
    try {
      await saveModelProfile(
        {
          name: 'Router',
          endpoint: 'https://openrouter.ai/api/v1',
          model: 'deepseek/deepseek-v4.1-flash-1017',
          protocol: 'responses',
          key: CANARY,
          priority: 250,
        },
        storage,
        { skipConnectionCheck: true },
      )
      const row = storage.modelProfileRows.list()[0]
      const { id: _id, workspaceId: _ws, ...values } = row
      storage.modelProfileRows.insert('pat-profile', {
        ...values,
        name: 'pat',
        credentialId: 'github.pat',
      })
    } finally {
      storage.close()
    }
    writeFileSync(join(dataDir, 'credentials', 'github.pat'), PAT_CANARY, { mode: 0o600 })
    return dataDir
  }

  it('refuses github.pat structurally, sends keys only on stdin, and enforces mode 600 + a clean product load', async () => {
    const fx = fixture()
    const dataDir = await localData(fx.dir)
    const remoteData = join(fx.dir, 'remote-data')
    const argv = ['--with-creds', '--data-dir', dataDir, '--remote-data-dir', remoteData]
    const res = await ps.poolSync(opts(argv), { env: fx.env, run: fx.run })
    const [n] = res.nodes
    assert.deepEqual(
      [n.creds.state, n.status, res.exitCode],
      ['synced', 'synced', 0],
      JSON.stringify(n.creds),
    )
    assert.deepEqual(n.creds.load, { enabledRows: 1, loaded: 1, errors: [] })
    assert.deepEqual(res.local.creds.skipped, [{ name: 'pat', reason: 'credential_refused' }])
    const credId = readdirCred(remoteData)
    const credPath = join(remoteData, 'credentials', credId)
    assert.equal(statSync(credPath).mode & 0o777, 0o600)
    assert.equal(readFileSync(credPath, 'utf8'), CANARY)
    assert.ok(existsSync(`${credPath}.pin`), 'pin written by the product writeCredentialPin')
    assert.equal(existsSync(join(remoteData, 'credentials', 'github.pat')), false)

    const b64 = Buffer.from(CANARY).toString('base64')
    const credCalls = fx.calls.filter(c => c.cmd === 'ssh' && c.input !== undefined)
    assert.equal(credCalls.length, 2, 'digest check, then apply')
    assert.equal(credCalls[0].input!.includes(b64), false, 'the check payload is key-free')
    assert.ok(credCalls[1].input!.includes(b64), 'apply carries the key on stdin')
    for (const c of fx.calls) {
      const argvText = c.args.join('\n')
      for (const secret of [CANARY, b64, PAT_CANARY, Buffer.from(PAT_CANARY).toString('base64')])
        assert.equal(argvText.includes(secret), false)
      for (const secret of [PAT_CANARY, Buffer.from(PAT_CANARY).toString('base64')])
        assert.equal((c.input ?? '').includes(secret), false)
    }
    const printed = JSON.stringify(res) + ps.formatTable(res)
    for (const secret of [CANARY, b64]) assert.equal(printed.includes(secret), false)

    const check = await ps.poolSync(opts([...argv, '--check']), { env: fx.env, run: fx.run })
    assert.deepEqual([check.nodes[0].creds.state, check.exitCode], ['ok', 0])
  })

  it('a remote credential with loose perms is drift in --check and re-written as 600 on sync', async () => {
    const fx = fixture()
    const dataDir = await localData(fx.dir)
    const remoteData = join(fx.dir, 'remote-data')
    const argv = ['--with-creds', '--data-dir', dataDir, '--remote-data-dir', remoteData]
    await ps.poolSync(opts(argv), { env: fx.env, run: fx.run })
    const credPath = join(remoteData, 'credentials', readdirCred(remoteData))
    chmodSync(credPath, 0o644)
    const check = await ps.poolSync(opts([...argv, '--check']), { env: fx.env, run: fx.run })
    assert.deepEqual(
      [check.nodes[0].creds.state, check.nodes[0].creds.profiles[0].cred, check.exitCode],
      ['drift', 'mode_644', 1],
    )
    const fixed = await ps.poolSync(opts(argv), { env: fx.env, run: fx.run })
    assert.equal(fixed.nodes[0].creds.state, 'synced')
    assert.equal(statSync(credPath).mode & 0o777, 0o600)
  })

  it('a stale remote model shape (32K window, max tokens, thinking level, costs) is drift and converges', async () => {
    const fx = fixture()
    const dataDir = await localData(fx.dir)
    const remoteData = join(fx.dir, 'remote-data')
    const argv = ['--with-creds', '--data-dir', dataDir, '--remote-data-dir', remoteData]
    await ps.poolSync(opts(argv), { env: fx.env, run: fx.run })
    const shape = (dir: string) => {
      const storage = new Store(dir, { autoRecover: false })
      try {
        const row = storage.modelProfileRows.list().find(r => r.name === 'Router')!
        const { contextWindow, maxTokens, thinkingLevel } = row
        const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } = row
        const costs = { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok }
        return { id: row.id, contextWindow, maxTokens, thinkingLevel, ...costs }
      } finally {
        storage.close()
      }
    }
    const want = shape(dataDir)
    const stale = {
      contextWindow: 32_768,
      maxTokens: 4_096,
      thinkingLevel: 'off' as const,
      inputCostPerMtok: 0,
      cachedInputCostPerMtok: 0,
      outputCostPerMtok: 0,
    }
    const remote = new Store(remoteData, { autoRecover: false })
    try {
      remote.modelProfileRows.update(want.id, stale)
    } finally {
      remote.close()
    }
    const check = await ps.poolSync(opts([...argv, '--check']), { env: fx.env, run: fx.run })
    const c = check.nodes[0].creds
    assert.deepEqual([c.state, c.profiles[0].row, check.exitCode], ['drift', 'drift', 1])
    assert.deepEqual(shape(remoteData), { id: want.id, ...stale }, 'check never writes')
    // Only MIRRORED_ROW_FIELDS are written onto an existing row: convergence proves every one is mirrored.
    const fixed = await ps.poolSync(opts(argv), { env: fx.env, run: fx.run })
    const f = fixed.nodes[0].creds
    assert.deepEqual([f.state, f.profiles[0].applied, fixed.exitCode], ['synced', ['row'], 0])
    assert.deepEqual(shape(remoteData), want)
    assert.ok(ps.MIRRORED_ROW_FIELDS.includes('contextWindow'))
  })

  it('assertSyncableCredential / buildCredsPayload refuse PAT-shaped and path-shaped ids', () => {
    for (const id of [
      'github.pat',
      'GitHub.PAT',
      'deploy.pat',
      'github-token',
      '../model-x',
      '.hidden',
      'a/b',
    ]) {
      assert.throws(() => ps.assertSyncableCredential(id), /credential|PAT/)
    }
    assert.equal(ps.assertSyncableCredential('model-0b1c'), 'model-0b1c')
    const local = {
      profiles: [
        { row: { id: 'x', credentialId: 'github.pat' }, credPath: '/dev/null', sha256: '0' },
      ],
    }
    assert.throws(() => ps.buildCredsPayload(local, new Set(['x'])), /git PAT/)
  })
})

function readdirCred(dataDir: string) {
  const out = spawnSync('ls', [join(dataDir, 'credentials')], { encoding: 'utf8' }).stdout.split(
    '\n',
  )
  const id = out.find(f => /^model-[0-9a-f-]+$/.test(f))
  assert.ok(id, 'synced credential file present')
  return id
}

describe('kovo-pool-sync: CLI', { concurrency: true }, () => {
  it('--json emits the stable schema; bad args exit 2', async t => {
    const fx = fixture()
    const sshShim = join(fx.fakeBin, 'ssh-shim')
    writeExec(
      sshShim,
      '#!/bin/sh\nwhile [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done\nshift 2\n[ -n "$1" ] || exit 0\nexec sh -c "$1"\n',
    )
    const env = { ...fx.env, ...fx.remoteEnv, HOME: fx.home, KOVO_SSH_BIN: sshShim }
    const cli = (args: string[]) =>
      spawnAsync(t, process.execPath, [SCRIPT, ...args], {
        cwd: process.cwd(),
        env,
        timeout: 60_000,
      })
    const [r, table, bad] = await Promise.all([
      cli(['--check', '--json']),
      cli(['--check']),
      cli(['--nope']),
    ])
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual(Object.keys(out), [
      'schema',
      'mode',
      'ok',
      'warnings',
      'exitCode',
      'local',
      'nodes',
    ])
    assert.deepEqual(out.warnings, [])
    assert.deepEqual([out.schema, out.mode, out.ok], ['kovo-pool-sync/v1', 'check', true])
    assert.deepEqual(Object.keys(out.local), ['branch', 'guardian', 'foundry', 'image', 'creds'])
    assert.deepEqual(Object.keys(out.nodes[0]), [
      'node',
      'host',
      'status',
      'error',
      'guardian',
      'foundry',
      'image',
      'creds',
    ])
    assert.deepEqual(Object.keys(out.nodes[0].guardian), ['state', 'remoteHead', 'detail'])
    assert.deepEqual(Object.keys(out.nodes[0].image), ['state', 'remoteHash', 'detail'])
    assert.match(table.stdout, /NODE\s+\| GUARDIAN\s+\| FOUNDRY\s+\| CREDS\s+\| IMAGE\s+\| STATUS/)
    assert.match(table.stdout, /w1\s+\| ok \w{8}/)
    assert.equal(bad.status, 2)
  })

  it('a sole legacy pool.json still drives the run end to end, with a rename warning on stderr', async t => {
    const fx = fixture()
    const sshShim = join(fx.fakeBin, 'ssh-shim')
    writeExec(
      sshShim,
      '#!/bin/sh\nwhile [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done\nshift 2\n[ -n "$1" ] || exit 0\nexec sh -c "$1"\n',
    )
    mkdirSync(fx.env.KOVO_STATE_DIR, { recursive: true })
    copyFileSync(fx.env.KOVO_POOL_CONFIG, join(fx.env.KOVO_STATE_DIR, 'pool.json'))
    const { KOVO_POOL_CONFIG: _file, ...base } = { ...fx.env, ...fx.remoteEnv, HOME: fx.home }
    const env = { ...base, KOVO_SSH_BIN: sshShim }
    const r = await spawnAsync(t, process.execPath, [SCRIPT, '--check', '--json'], {
      cwd: process.cwd(),
      env,
      timeout: 60_000,
    })
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual([out.ok, out.nodes[0].node, out.warnings.length], [true, 'w1', 1])
    assert.match(
      r.stderr,
      /warning: legacy .*pool\.json is deprecated: rename it to .*compute-pool\.json/,
    )
  })
})
