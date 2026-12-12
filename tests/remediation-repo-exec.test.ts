/**
 * `kovo.repoExec` (`execInPatchedRepo`) locked 3-tier policy (`REPOEXEC-NETWORK-POLICY: a+`), hermetic (<5s):
 * Tier-1 offline args, Phase-1 lockfile-only staging (no app source, no secrets), Tier-3 opt-out never passing,
 * lockfile-hash cache keying, the Phase-1 shared public-egress proxy wiring, and the real Docker-CLI spawn via a PATH shim.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer, connect, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, test } from 'node:test'
import {
  createRepoExecEgress,
  defaultRepoExecDocker,
  execInPatchedRepo,
  REPO_EXEC_ABORTED_REASON,
  REPO_EXEC_RUNS_COUNTER,
  type DockerExecResult,
  type RepoExecDocker,
  type RepoExecEgress,
} from '../src/server/remediation/repo-exec.ts'
import {
  lockfileCacheKey,
  selectRepoExecToolchain,
  stageLockfilesOnly,
} from '../src/server/remediation/repo-exec-policy.ts'

const cleanup: string[] = []
afterEach(() => {
  for (const dir of cleanup.splice(0)) rmSync(dir, { recursive: true, force: true })
})

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  cleanup.push(dir)
  return dir
}

function makeRepo(files: Record<string, string>): string {
  const repo = tempDir('repo-exec-repo-')
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(join(repo, rel, '..'), { recursive: true })
    writeFileSync(join(repo, rel), content)
  }
  return repo
}

const ok = (over: Partial<DockerExecResult> = {}): DockerExecResult => ({
  exitCode: 0,
  stdout: '',
  stderr: '',
  outputTruncated: false,
  ...over,
})

function argValue(args: readonly string[], flag: string): string[] {
  return args.flatMap((a, i) => (a === flag ? [args[i + 1]!] : []))
}

function mountSource(args: readonly string[]): string {
  const mount = argValue(args, '--mount')[0]!
  return /source=([^,]+)/.exec(mount)![1]!
}

function listTree(root: string, rel = ''): string[] {
  return readdirSync(join(root, rel), { withFileTypes: true }).flatMap(e => {
    const path = rel ? `${rel}/${e.name}` : e.name
    return e.isDirectory() ? [path + '/', ...listTree(root, path)] : [path]
  })
}

function fakeEgress(state: { opened: number; closed: number; denials?: string[] }): RepoExecEgress {
  return async () => {
    state.opened += 1
    return {
      socketDir: tempDir('repo-exec-egress-'),
      denials: state.denials ?? [],
      close: async () => {
        state.closed += 1
      },
    }
  }
}

const NPM_REPO = {
  'package.json': JSON.stringify({
    name: 'app',
    version: '1.0.0',
    scripts: { test: 'node test.js' },
  }),
  'package-lock.json': JSON.stringify({
    lockfileVersion: 3,
    packages: { 'node_modules/left': { version: '1.2.3' } },
  }),
  'src/app.js': 'module.exports = () => 1\n',
  'test.js': 'require("./src/app.js")\n',
  '.env': 'DATABASE_PASSWORD=hunter2\n',
  '.npmrc': '//registry.example/:_authToken=secret-token\n',
}

test('Tier 1: pre-installed workspace runs offline, hardened, with no secrets in the COW scratch', async () => {
  const repo = makeRepo({ ...NPM_REPO, 'node_modules/left/index.js': 'module.exports = 1\n' })
  symlinkSync('../left/index.js', join(repo, 'node_modules', 'left-bin'))
  const calls: Array<{ args: readonly string[]; tree: string[] }> = []
  const docker: RepoExecDocker = async args => {
    calls.push({ args, tree: listTree(mountSource(args)) })
    return ok({ stdout: 'tests ok' })
  }
  const counters: string[] = []
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: repo,
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    docker,
    egress: () => assert.fail('Tier 1 must never open egress'),
    onCounter: c => counters.push(c),
  })
  assert.equal(res.status, 'passed')
  assert.equal(res.tier, 'offline_preinstalled')
  assert.deepEqual(counters, [REPO_EXEC_RUNS_COUNTER])
  assert.equal(calls.length, 1)
  const { args, tree } = calls[0]!
  assert.deepEqual(argValue(args, '--network'), ['none'])
  assert.deepEqual(argValue(args, '--cap-drop'), ['ALL'])
  assert.deepEqual(argValue(args, '--user'), ['10001:10001'])
  assert.ok(args.includes('--read-only') && args.includes('--pull=never'))
  assert.match(argValue(args, '--tmpfs')[0]!, /^\/tmp:rw,nosuid,nodev,size=\d+$/)
  assert.deepEqual(argValue(args, '--env'), ['HOME=/tmp'], 'no host env / secrets forwarded')
  assert.ok(tree.includes('node_modules/left/index.js') && tree.includes('node_modules/left-bin'))
  assert.ok(tree.includes('src/app.js'))
  assert.ok(
    !tree.includes('.env') && !tree.includes('.npmrc'),
    `secrets leaked into scratch: ${tree.join(',')}`,
  )
  assert.equal(args.at(-1), 'umask 0000\nnpm test')
  assert.ok(!existsSync(mountSource(args)), 'scratch disposed after the run')

  const failed = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: repo,
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    docker: async () => ok({ exitCode: 1, stderr: 'assertion failed' }),
  })
  assert.equal(failed.status, 'failed')
  assert.equal(failed.exitCode, 1)
})

test('Tier 2: Phase 1 mounts ONLY manifest + lockfile behind the egress proxy; Phase 2 runs offline', async () => {
  const repo = makeRepo(NPM_REPO)
  const egressState = { opened: 0, closed: 0 }
  const calls: Array<{ args: readonly string[]; tree: string[] }> = []
  const docker: RepoExecDocker = async args => {
    const src = mountSource(args)
    calls.push({ args, tree: listTree(src) })
    if (args.includes('ci')) {
      mkdirSync(join(src, 'node_modules', 'left'), { recursive: true })
      writeFileSync(join(src, 'node_modules', 'left', 'index.js'), 'module.exports = 1\n')
    }
    return ok()
  }
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: repo,
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    docker,
    egress: fakeEgress(egressState),
  })
  assert.equal(res.status, 'passed')
  assert.equal(res.tier, 'registry_deps')
  assert.equal(res.cacheHit, false)
  assert.deepEqual(egressState, { opened: 1, closed: 1 })
  assert.equal(calls.length, 3, 'Phase 1 install, Phase 2 offline rebuild, Phase 2 test command')

  const [install, rebuild, run] = calls
  assert.deepEqual(
    install!.tree.sort(),
    ['package-lock.json', 'package.json'],
    'Phase 1 sees no source/secrets',
  )
  assert.deepEqual(
    argValue(install!.args, '--network'),
    ['none'],
    'Phase 1 has no network; only the egress socket',
  )
  assert.deepEqual(argValue(install!.args, '--cap-drop'), ['ALL'])
  assert.match(
    argValue(install!.args, '--mount')[1]!,
    /^type=bind,source=[^,]+,target=\/kovo-egress,readonly$/,
  )
  const env = argValue(install!.args, '--env')
  assert.ok(env.includes('HTTPS_PROXY=http://127.0.0.1:3128'))
  assert.ok(env.includes('npm_config_ignore_scripts=true'))
  assert.ok(!env.some(e => /hunter2|secret-token/.test(e)))
  assert.deepEqual(install!.args.slice(-5), [
    'npm',
    'ci',
    '--ignore-scripts',
    '--no-audit',
    '--no-fund',
  ])

  assert.deepEqual(argValue(rebuild!.args, '--network'), ['none'])
  assert.equal(rebuild!.args.at(-1), 'umask 0000\nnpm rebuild', 'rebuild is its own offline step')
  assert.deepEqual(argValue(run!.args, '--network'), ['none'])
  assert.ok(run!.tree.includes('node_modules/left/index.js') && run!.tree.includes('src/app.js'))
  assert.ok(!run!.tree.includes('.env') && !run!.tree.includes('.npmrc'))
  assert.equal(run!.args.at(-1), 'umask 0000\nnpm test')
})

test('Tier 3: per-project opt-out returns toolchain_unavailable, never passed, and still counts the run', async () => {
  const counters: string[] = []
  const res = await execInPatchedRepo({
    repoDir: makeRepo(NPM_REPO),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    registryPolicy: 'offline_only',
    docker: () => assert.fail('opt-out must not start any container'),
    egress: () => assert.fail('opt-out must not open egress'),
    onCounter: c => counters.push(c),
  })
  assert.equal(res.status, 'toolchain_unavailable')
  assert.notEqual(res.status, 'passed')
  assert.equal(res.reason, 'public_registry_deps_opted_out')
  assert.deepEqual(counters, [REPO_EXEC_RUNS_COUNTER])
  assert.equal(typeof res.stdout, 'string')
  assert.equal(typeof res.stderr, 'string')
})

test('Tier 3: private-registry install failure surfaces egress denials as toolchain_unavailable', async () => {
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo(NPM_REPO),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    docker: async () => ok({ exitCode: 1, stderr: 'npm ERR! 403' }),
    egress: fakeEgress({
      opened: 0,
      closed: 0,
      denials: ['npm.internal.corp:443: host not on public-registry allowlist'],
    }),
  })
  assert.equal(res.status, 'toolchain_unavailable')
  assert.equal(res.reason, 'dependency_install_failed')
  assert.equal(res.exitCode, 1)
  assert.match(res.stderr, /\[egress denied\] npm\.internal\.corp:443/)

  const noDocker = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo({ ...NPM_REPO, 'node_modules/x.js': '' }),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    docker: async () => ok({ exitCode: null, spawnError: 'spawn docker ENOENT' }),
  })
  assert.equal(noDocker.status, 'toolchain_unavailable')
  assert.match(noDocker.reason!, /^docker_unavailable/)

  const noLock = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo({ 'src/app.js': '' }),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    docker: () => assert.fail('no lockfile must not start containers'),
  })
  assert.equal(noLock.reason, 'no_supported_lockfile')
})

test('lockfile-hash cache keying: identical lockfiles reuse Phase 1, changed lockfiles miss', async () => {
  const cacheDir = tempDir('repo-exec-cache-')
  let installs = 0
  const docker: RepoExecDocker = async args => {
    if (args.includes('ci')) {
      installs += 1
      mkdirSync(join(mountSource(args), 'node_modules', 'left'), { recursive: true })
    }
    return ok()
  }
  const egressState = { opened: 0, closed: 0 }
  const run = (files: Record<string, string>) =>
    execInPatchedRepo({
      registryPolicy: 'allow_public',
      repoDir: makeRepo(files),
      command: 'npm test',
      image: 'kovo-worker:test',
      cacheDir,
      docker,
      egress: fakeEgress(egressState),
    })
  assert.equal((await run(NPM_REPO)).cacheHit, false)
  const counters: string[] = []
  const hit = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo({ ...NPM_REPO, 'src/app.js': 'changed source does not change the key\n' }),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir,
    docker,
    egress: fakeEgress(egressState),
    onCounter: c => counters.push(c),
  })
  assert.equal(hit.cacheHit, true)
  assert.deepEqual(counters, [REPO_EXEC_RUNS_COUNTER, 'remediation.repo_exec.cache_hits'])
  assert.equal(installs, 1)
  assert.equal(egressState.opened, 1)
  const changedLock = {
    ...NPM_REPO,
    'package-lock.json': NPM_REPO['package-lock.json'].replace('1.2.3', '1.2.4'),
  }
  assert.equal((await run(changedLock)).cacheHit, false)
  assert.equal(installs, 2)

  const repo = makeRepo(NPM_REPO)
  const toolchain = selectRepoExecToolchain(repo)!
  const staged = stageLockfilesOnly(repo, toolchain, tempDir('repo-exec-stage-'))
  const key = lockfileCacheKey(toolchain, 'img:a', staged)
  assert.equal(
    lockfileCacheKey(toolchain, 'img:a', [...staged].reverse()),
    key,
    'order-independent',
  )
  assert.notEqual(lockfileCacheKey(toolchain, 'img:b', staged), key, 'image-scoped')
})

test('Phase-1 staging refuses a symlinked lockfile (no-follow reader)', () => {
  const repo = makeRepo({ 'package.json': '{}', 'secret.txt': 'top secret' })
  symlinkSync(join(repo, 'secret.txt'), join(repo, 'package-lock.json'))
  const toolchain = selectRepoExecToolchain(makeRepo({ 'package-lock.json': '{}' }))!
  assert.throws(
    () => stageLockfilesOnly(repo, toolchain, tempDir('repo-exec-stage-')),
    /non-regular file/,
  )
})

async function connectThrough(socketPath: string, target: string): Promise<string> {
  const socket = connect(socketPath)
  await once(socket, 'connect')
  socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`)
  const [first] = (await once(socket, 'data')) as [Buffer]
  let text = first.toString('utf8')
  if (text.startsWith('HTTP/1.1 200')) {
    socket.write('ping')
    const [echo] = (await once(socket, 'data')) as [Buffer]
    text += echo.toString('utf8')
  }
  socket.destroy()
  return text
}

test('Phase-1 egress rides the shared public-egress proxy: registry allowlist, public pinned IPs only', async () => {
  const upstream: Server = createServer(s => s.pipe(s))
  await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
  const upstreamPort = (upstream.address() as { port: number }).port
  const dialed: string[] = []
  const socketDir = tempDir('repo-exec-sock-')
  const session = await createRepoExecEgress({
    kind: 'injected',
    resolveHost: async host => (host === 'pypi.org' ? ['10.0.0.5'] : ['104.16.0.34']),
    dial: (address, port) => {
      dialed.push(`${address}:${port}`)
      return connect(upstreamPort, '127.0.0.1')
    },
    localAddresses: () => [],
  })(socketDir)
  const socketPath = join(socketDir, 'proxy.sock')
  try {
    assert.equal(session.socketDir, socketDir)
    assert.match(
      await connectThrough(socketPath, 'registry.npmjs.org:443'),
      /^HTTP\/1\.1 200[\s\S]*ping$/,
    )
    assert.match(await connectThrough(socketPath, 'evil.example:443'), /^HTTP\/1\.1 403/)
    assert.match(await connectThrough(socketPath, 'registry.npmjs.org:22'), /^HTTP\/1\.1 403/)
    assert.match(
      await connectThrough(socketPath, 'pypi.org:443'),
      /^HTTP\/1\.1 403/,
      'RFC1918 resolution refused',
    )
    assert.deepEqual(dialed, ['104.16.0.34:443'])
    assert.ok(session.denials.some(d => d.startsWith('evil.example:443: host_not_allowlisted')))
    assert.ok(session.denials.some(d => d.startsWith('registry.npmjs.org:22: port_not_allowed')))
    assert.ok(session.denials.some(d => d === 'pypi.org:443: non_public_address (10.0.0.5)'))
  } finally {
    await session.close()
    upstream.close()
  }
})

test('default Docker runner spawns the real CLI (PATH shim), keeps the output tail, and flags truncation', async () => {
  const shimDir = tempDir('repo-exec-shim-')
  const shim = join(shimDir, 'docker')
  writeFileSync(
    shim,
    '#!/bin/sh\necho "args:$*"\nhead -c 200000 /dev/zero | tr "\\0" x 1>&2\nexit 3\n',
  )
  chmodSync(shim, 0o755)
  const previous = process.env.PATH
  process.env.PATH = `${shimDir}:${previous ?? ''}`
  try {
    const res = await defaultRepoExecDocker(
      ['run', '--network', 'none', 'img'],
      AbortSignal.timeout(4_000),
    )
    assert.equal(res.exitCode, 3)
    assert.match(res.stdout, /args:run --network none img/)
    assert.equal(res.outputTruncated, true)
    assert.ok(res.stderr.length > 0 && res.stderr.length <= 64 * 1024)
  } finally {
    process.env.PATH = previous
  }
})

test('cancellation: a pre-aborted signal never spawns the Docker CLI (PATH shim) nor opens egress', async () => {
  const shimDir = tempDir('repo-exec-abort-shim-')
  const marker = join(shimDir, 'spawned')
  writeFileSync(join(shimDir, 'docker'), `#!/bin/sh\ntouch "${marker}"\nexit 0\n`)
  chmodSync(join(shimDir, 'docker'), 0o755)
  const previous = process.env.PATH
  process.env.PATH = `${shimDir}:${previous ?? ''}`
  try {
    const aborted = AbortSignal.abort()
    const direct = await defaultRepoExecDocker(['run', '--name', 'kovo-x', 'img'], aborted)
    assert.equal(direct.exitCode, null)
    assert.equal(direct.stderr, REPO_EXEC_ABORTED_REASON)
    const res = await execInPatchedRepo({
      registryPolicy: 'allow_public',
      repoDir: makeRepo(NPM_REPO),
      command: 'npm test',
      image: 'kovo-worker:test',
      cacheDir: tempDir('repo-exec-cache-'),
      signal: aborted,
      egress: () => assert.fail('an aborted run must not open egress'),
    })
    assert.equal(res.status, 'toolchain_unavailable')
    assert.equal(res.reason, REPO_EXEC_ABORTED_REASON)
    assert.equal(existsSync(marker), false, 'docker was never spawned')
  } finally {
    process.env.PATH = previous
  }
})

test('cancellation between phases: no Phase-2 container after an abort, scratch dir removed', async () => {
  const controller = new AbortController()
  const mounts: string[] = []
  const docker: RepoExecDocker = async args => {
    const src = mountSource(args)
    mounts.push(src)
    mkdirSync(join(src, 'node_modules', 'left'), { recursive: true })
    controller.abort()
    return ok()
  }
  const res = await execInPatchedRepo({
    registryPolicy: 'allow_public',
    repoDir: makeRepo(NPM_REPO),
    command: 'npm test',
    image: 'kovo-worker:test',
    cacheDir: tempDir('repo-exec-cache-'),
    signal: controller.signal,
    docker,
    egress: fakeEgress({ opened: 0, closed: 0 }),
  })
  assert.equal(mounts.length, 1, 'only the Phase-1 install ran')
  assert.equal(res.status, 'toolchain_unavailable')
  assert.equal(res.reason, REPO_EXEC_ABORTED_REASON)
  assert.equal(existsSync(mounts[0]!), false, 'scratch tree is removed on cancellation')
})
