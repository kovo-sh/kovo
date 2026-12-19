/**
 * install/install.sh end to end against a temp HOME and a loopback fixture server (fake Node tarball, SHASUMS256.txt,
 * GitHub release API and codeload source tarball). Never touches the network or the real home directory.
 *
 * The fixture server runs in a worker thread (this same file, `!isMainThread`) so the main thread can drive the
 * installer with a synchronous `spawnSync` without starving the server's event loop.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads'
import { gzipSync } from 'node:zlib'

const ROOT = resolve(import.meta.dirname, '..')
const INSTALL_SH = join(ROOT, 'install', 'install.sh')
const INSTALL_PS1 = join(ROOT, 'install', 'install.ps1')
const NODE_VERSION = '24.24.0'
const posixOnly =
  process.platform === 'win32' || process.getuid?.() === 0
    ? 'install.sh is POSIX-only and refuses to run as root'
    : false

const nodeOs = process.platform === 'darwin' ? 'darwin' : 'linux'
const nodeArch = process.arch === 'arm64' ? 'arm64' : 'x64'
const nodeDist = `node-v${NODE_VERSION}-${nodeOs}-${nodeArch}`

type FixtureOptions = { dir: string; releaseTag: string }
type Fixture = {
  base: string
  nodeSha: string
  requests: () => Promise<string[]>
}
type WorkerReply = { port: number; nodeSha: string } | { requests: string[] }

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const FIXTURE_COMMIT = '0123456789abcdef0123456789abcdef01234567'

/** A pax global extended header (typeflag `g`) carrying `comment=<commit>`, as `git archive` / codeload emit. */
function paxCommitHeader(commit: string): Buffer {
  const record = `52 comment=${commit}\n`
  const header = Buffer.alloc(512)
  const put = (offset: number, value: string) => header.write(value, offset, 'ascii')
  put(0, 'pax_global_header')
  put(100, '0000666\0')
  put(108, '0000000\0')
  put(116, '0000000\0')
  put(124, `${record.length.toString(8).padStart(11, '0')}\0`)
  put(136, '00000000000\0')
  put(148, '        ')
  put(156, 'g')
  put(257, 'ustar\0')
  put(263, '00')
  let sum = 0
  for (const byte of header) sum += byte
  put(148, `${sum.toString(8).padStart(6, '0')}\0 `)
  const data = Buffer.alloc(512)
  data.write(record, 0, 'ascii')
  return Buffer.concat([header, data])
}

function tarGz(cwd: string, entry: string, out: string): Buffer {
  const res = spawnSync('tar', ['-czf', out, entry], { cwd })
  assert.equal(res.status, 0, String(res.stderr))
  return readFileSync(out)
}

/** Worker side: build the fake artifacts in `dir` and serve them on 127.0.0.1 until told to close. */
async function serveFixture({ dir, releaseTag }: FixtureOptions): Promise<void> {
  const port = parentPort
  if (!port) throw new Error('serveFixture must run in a worker thread')

  // Fake Node: answers --version, otherwise records its argv into $HOME/node-argv.txt.
  const nodeBin = join(dir, nodeDist, 'bin')
  mkdirSync(nodeBin, { recursive: true })
  writeFileSync(
    join(nodeBin, 'node'),
    `#!/bin/sh\nif [ "$1" = "--version" ]; then echo v${NODE_VERSION}; exit 0; fi\nprintf '%s\\n' "$@" > "$HOME/node-argv.txt"\n`,
  )
  chmodSync(join(nodeBin, 'node'), 0o755)
  const nodeTar = tarGz(dir, nodeDist, join(dir, 'node.tar.gz'))
  const nodeSha = createHash('sha256').update(nodeTar).digest('hex')
  const shasums = [
    `${'0'.repeat(64)}  node-v${NODE_VERSION}-win-x64.zip`,
    `${nodeSha}  ${nodeDist}.tar.gz`,
    '',
  ].join('\n')

  // Fake codeload tarball: <repo>-<ref>/ with packages/cli plus unrelated repo content that must not be installed.
  const srcTop = join(dir, 'kovo-fixture-ref')
  mkdirSync(join(srcTop, 'packages', 'cli', 'bin'), { recursive: true })
  mkdirSync(join(srcTop, 'packages', 'cli', 'src'), { recursive: true })
  mkdirSync(join(srcTop, 'src', 'server'), { recursive: true })
  writeFileSync(join(srcTop, 'packages', 'cli', 'bin', 'kovo.mjs'), '// fixture bin\n')
  writeFileSync(join(srcTop, 'packages', 'cli', 'src', 'cli.mjs'), '// fixture cli\n')
  writeFileSync(join(srcTop, 'src', 'server', 'not-the-cli.ts'), '// must not be installed\n')
  const plainSrc = spawnSync('tar', ['-cf', '-', 'kovo-fixture-ref'], {
    cwd: dir,
    maxBuffer: 64 << 20,
  })
  assert.equal(plainSrc.status, 0, String(plainSrc.stderr))
  const srcTar = gzipSync(Buffer.concat([paxCommitHeader(FIXTURE_COMMIT), plainSrc.stdout]))

  const requests: string[] = []
  const server = createServer((req, res) => {
    const url = req.url ?? ''
    requests.push(url)
    const send = (body: string | Buffer, type = 'application/octet-stream') => {
      res.writeHead(200, { 'content-type': type })
      res.end(body)
    }
    if (url === `/node/v${NODE_VERSION}/${nodeDist}.tar.gz`) return send(nodeTar)
    if (url === `/node/v${NODE_VERSION}/SHASUMS256.txt`) return send(shasums, 'text/plain')
    if (url === '/api/releases/latest')
      return send(JSON.stringify({ tag_name: releaseTag, name: 'x' }), 'application/json')
    if (url.startsWith('/codeload/kovo-sh/kovo/tar.gz/')) return send(srcTar)
    res.writeHead(404)
    res.end('not found')
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  port.on('message', (msg: string) => {
    if (msg === 'requests') return port.postMessage({ requests })
    server.closeAllConnections()
    server.close(() => port.close())
  })
  port.postMessage({ port: (server.address() as AddressInfo).port, nodeSha })
}

if (!isMainThread) await serveFixture(workerData as FixtureOptions)

/** Main side: start the fixture worker; it is closed when the test ends. */
async function startFixture(
  t: { after: (fn: () => Promise<void>) => void },
  { releaseTag = 'v9.9.9' } = {},
): Promise<Fixture> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-installer-fixture-'))
  // execArgv: [] keeps the runner's `--test*` flags and `--import` preloads (which start a node:test harness and
  // `--test-force-exit` the thread) out of the fixture worker.
  const worker = new Worker(new URL(import.meta.url), {
    workerData: { dir, releaseTag },
    execArgv: [],
  })
  const next = () =>
    new Promise<WorkerReply>((done, fail) => {
      const onExit = (code: number) => fail(new Error(`fixture worker exited early (code ${code})`))
      worker.once('exit', onExit)
      worker.once('error', fail)
      worker.once('message', (msg: WorkerReply) => {
        worker.off('exit', onExit)
        worker.off('error', fail)
        done(msg)
      })
    })
  t.after(async () => {
    const exited = new Promise(r => worker.once('exit', r))
    worker.postMessage('close')
    await exited
    rmSync(dir, { recursive: true, force: true })
  })
  const ready = await next()
  assert.ok('port' in ready)
  return {
    base: `http://127.0.0.1:${ready.port}`,
    nodeSha: ready.nodeSha,
    requests: async () => {
      const reply = next()
      worker.postMessage('requests')
      const got = await reply
      assert.ok('requests' in got)
      return got.requests
    },
  }
}

type RunResult = { code: number | null; stdout: string; stderr: string }

/**
 * A fake system `node` on PATH reporting `version`: answers the installer's `-p` probes, runs the shim's `-e` version
 * check on the real Node with `process.versions.node` overridden, and otherwise records its argv like the fake
 * private runtime does.
 */
function writeSystemNode(dir: string, version: string): string {
  mkdirSync(dir, { recursive: true })
  const bin = join(dir, 'node')
  writeFileSync(
    bin,
    [
      '#!/bin/sh',
      `if [ "$*" = '-p process.versions.node' ]; then echo ${version}; exit 0; fi`,
      `if [ "$*" = '-p process.execPath' ]; then echo '${bin}'; exit 0; fi`,
      `if [ "$1" = '-e' ]; then exec '${process.execPath}' -e "Object.defineProperty(process.versions, 'node', { value: '${version}' }); $2"; fi`,
      'printf \'%s\\n\' "$@" > "$HOME/node-argv.txt"',
      '',
    ].join('\n'),
  )
  chmodSync(bin, 0o755)
  return bin
}

function runInstaller(
  home: string,
  fx: Fixture,
  args: string[],
  env: Record<string, string> = {},
): RunResult {
  const res = spawnSync('sh', [INSTALL_SH, ...args], {
    encoding: 'utf8',
    timeout: 60_000,
    env: {
      PATH: OLD_NODE_PATH,
      HOME: home,
      SHELL: '/bin/bash',
      KOVO_INSTALL_TEST_NODE_BASE_URL: `${fx.base}/node`,
      KOVO_INSTALL_TEST_CLI_BASE_URL: `${fx.base}/codeload`,
      KOVO_INSTALL_TEST_RELEASES_API_URL: `${fx.base}/api/releases/latest`,
      KOVO_INSTALL_TEST_NODE_SHA256: fx.nodeSha,
      ...env,
    },
  })
  return { code: res.status, stdout: res.stdout, stderr: res.stderr }
}

// Tests register only on the main thread (the worker thread re-imports this file to serve fixtures).
const mainTest = isMainThread ? test : ((() => undefined) as unknown as typeof test)

let OLD_NODE_PATH = ''
if (isMainThread) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-installer-old-node-'))
  after(() => rmSync(dir, { recursive: true, force: true }))
  OLD_NODE_PATH = `${dir}:${process.env.PATH ?? '/usr/bin:/bin'}`
  writeSystemNode(dir, '18.19.0')
}

mainTest('both installers pin the minimum Node to packages/cli engines.node', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'packages', 'cli', 'package.json'), 'utf8'))
  const min = /^>=(\d+\.\d+\.\d+)$/.exec(pkg.engines.node)?.[1]
  assert.ok(min, pkg.engines.node)
  assert.equal(/^NODE_MIN_VERSION='([^']*)'$/m.exec(readFileSync(INSTALL_SH, 'utf8'))?.[1], min)
  assert.equal(/\$NodeMinVersion = '([^']*)'/.exec(readFileSync(INSTALL_PS1, 'utf8'))?.[1], min)
})

mainTest(
  'install.ps1 probes the PATH node and downloads only when it is missing or too old',
  () => {
    const ps1 = readFileSync(INSTALL_PS1, 'utf8')
    assert.match(ps1, /& \$found\.Source -p process\.versions\.node/)
    assert.match(ps1, /\[version\]\$foundVersion -ge \[version\]\$NodeMinVersion/)
    const probe = ps1.indexOf('if ($systemNode) {')
    const download = ps1.indexOf('Invoke-WebRequest -UseBasicParsing -Uri "$NodeBaseUrl')
    assert.ok(
      probe > 0 && download > probe,
      'the Node download sits in the else branch of the probe',
    )
    assert.match(ps1, /if \(-not \$systemNode\) \{ Move-Item/)
    // Shim: private runtime first, then the recorded system Node behind a version check, else one error + exit 1.
    assert.match(ps1, /'if exist "%KOVO_ROOT%\\runtime\\node\\node\.exe" goto private'/)
    assert.match(ps1, /-e `"\$nodeOk`" >nul 2>&1 \|\| goto stale/)
    assert.match(ps1, /re-run the Kovo installer in PowerShell: \$reinstall/)
  },
)

mainTest(
  'install.sh passes a POSIX sh syntax check',
  { skip: process.platform === 'win32' },
  () => {
    const res = spawnSync('sh', ['-n', INSTALL_SH], { encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
  },
)

mainTest(
  'install.sh pins a SHA-256 for every supported platform of one Node 24 version, matching install.ps1',
  () => {
    const sh = readFileSync(INSTALL_SH, 'utf8')
    const ps1 = readFileSync(INSTALL_PS1, 'utf8')
    const shVersion = /^NODE_VERSION='(24\.\d+\.\d+)'$/m.exec(sh)?.[1]
    const psVersion = /\$NodeVersion = '(24\.\d+\.\d+)'/.exec(ps1)?.[1]
    assert.ok(shVersion)
    assert.equal(psVersion, shVersion)
    for (const plat of ['DARWIN_ARM64', 'DARWIN_X64', 'LINUX_ARM64', 'LINUX_X64']) {
      assert.match(sh, new RegExp(`^NODE_SHA256_${plat}='[0-9a-f]{64}'$`, 'm'), plat)
    }
    for (const arch of ['x64', 'arm64'])
      assert.match(ps1, new RegExp(`'${arch}'\\s+= '[0-9a-f]{64}'`), arch)
    assert.doesNotMatch(sh, /^[^#]*\bsudo\s+[a-z-]/m, 'never invokes sudo')
  },
)

mainTest(
  'install.sh installs the verified runtime, only packages/cli, the shim and one PATH block',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t)
    const home = tempDir(t, 'kovo-installer-home-')
    const res = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: 'agents/onboarding-proto',
    })
    assert.equal(res.code, 0, res.stderr)

    const kovo = join(home, '.kovo')
    assert.ok(existsSync(join(kovo, 'runtime', 'node', 'bin', 'node')))
    assert.ok(existsSync(join(kovo, 'cli', 'bin', 'kovo.mjs')))
    assert.ok(existsSync(join(kovo, 'cli', 'src', 'cli.mjs')))
    assert.ok(!existsSync(join(kovo, 'cli', 'src', 'server')), 'only packages/cli is installed')
    assert.equal(
      readFileSync(join(kovo, 'cli', '.install-ref'), 'utf8').trim(),
      'agents/onboarding-proto',
    )
    assert.ok(
      (await fx.requests()).includes('/codeload/kovo-sh/kovo/tar.gz/agents/onboarding-proto'),
    )
    assert.ok(
      !(await fx.requests()).includes('/api/releases/latest'),
      'an explicit ref skips the release lookup',
    )
    assert.equal(statSync(join(kovo, 'bin', 'kovo')).mode & 0o777, 0o755)
    assert.equal(statSync(kovo).mode & 0o777, 0o700)
    assert.ok(
      !readFileSync(join(kovo, 'bin', 'kovo'), 'utf8').includes(home),
      'shim resolves paths at run time',
    )
    assert.deepEqual(
      readdirSync(kovo).filter(n => n.startsWith('.install-tmp')),
      [],
      'staging dir is cleaned up',
    )
    assert.match(
      res.stderr,
      /export PATH="\$HOME\/\.kovo\/bin:\$PATH"/,
      'prints how to use kovo right now',
    )

    // The shim runs the private node on the installed CLI entry point.
    const shim = spawnSync(join(kovo, 'bin', 'kovo'), ['status', '--json'], {
      env: { HOME: home, PATH: '/usr/bin:/bin' },
    })
    assert.equal(shim.status, 0, String(shim.stderr))
    assert.deepEqual(readFileSync(join(home, 'node-argv.txt'), 'utf8').trim().split('\n'), [
      join(kovo, 'cli', 'bin', 'kovo.mjs'),
      'status',
      '--json',
    ])

    const rc = readFileSync(join(home, '.bashrc'), 'utf8')
    assert.equal(rc.split('# >>> kovo >>>').length - 1, 1)
    assert.match(rc, /export PATH="\$HOME\/\.kovo\/bin:\$PATH"/)

    // Re-running (upgrade) replaces the runtime/CLI and keeps a single PATH block.
    writeFileSync(join(kovo, 'cli', 'stale-file'), 'x')
    const again = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: 'agents/onboarding-proto',
    })
    assert.equal(again.code, 0, again.stderr)
    assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), rc)
    assert.ok(!existsSync(join(kovo, 'cli', 'stale-file')))
  },
)

mainTest(
  'install.sh puts PATH where non-interactive agent shells see it and records the installed ref + commit',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t)
    const home = tempDir(t, 'kovo-installer-home-')
    // Ubuntu's default ~/.bashrc returns early for non-interactive shells; an older install appended after it.
    const guard = 'case $- in\n    *i*) ;;\n      *) return;;\nesac\nalias ll="ls -alF"\n'
    const oldBlock = '\n# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\n# <<< kovo <<<\n'
    writeFileSync(join(home, '.bashrc'), `# ~/.bashrc\n${guard}${oldBlock}`)
    writeFileSync(join(home, '.profile'), '# ~/.profile\n')
    const res = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: 'agents/onboarding-proto',
    })
    assert.equal(res.code, 0, res.stderr)

    const bashrc = readFileSync(join(home, '.bashrc'), 'utf8')
    assert.ok(bashrc.startsWith('# >>> kovo >>>\n'), bashrc)
    assert.equal(
      bashrc.split('# >>> kovo >>>').length - 1,
      1,
      'the old appended block was moved, not duplicated',
    )
    assert.ok(bashrc.includes(guard), 'user lines are kept')
    assert.match(
      readFileSync(join(home, '.profile'), 'utf8'),
      /^# ~\/\.profile\n\n# >>> kovo >>>\n/,
    )
    assert.ok(
      res.stderr.includes(`kovo is installed at ${join(home, '.kovo', 'bin', 'kovo')}`),
      res.stderr,
    )

    // A non-interactive shell sourcing ~/.bashrc (what ssh / agent tools do) now resolves kovo before the guard.
    const probe = spawnSync('sh', ['-c', '. "$HOME/.bashrc"; command -v kovo'], {
      encoding: 'utf8',
      env: { HOME: home, PATH: '/usr/bin:/bin' },
    })
    assert.equal(probe.stdout.trim(), join(home, '.kovo', 'bin', 'kovo'), probe.stderr)

    assert.deepEqual(JSON.parse(readFileSync(join(home, '.kovo', 'cli', 'install.json'), 'utf8')), {
      ref: 'agents/onboarding-proto',
      commit: FIXTURE_COMMIT,
    })
    const again = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: 'agents/onboarding-proto',
    })
    assert.equal(again.code, 0, again.stderr)
    assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), bashrc, 'idempotent')
  },
)

mainTest(
  'install.sh reuses a new-enough system Node: no Node download, and the shim runs that Node',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t)
    const home = tempDir(t, 'kovo-installer-home-')
    const kovo = join(home, '.kovo')
    const ref = 'agents/onboarding-proto'
    // First install with a too-old system Node: the private runtime is downloaded.
    assert.equal(runInstaller(home, fx, ['--no-setup'], { KOVO_INSTALL_REF: ref }).code, 0)
    assert.ok(existsSync(join(kovo, 'runtime', 'node', 'bin', 'node')))
    const nodeRequests = (await fx.requests()).filter(u => u.startsWith('/node/')).length
    assert.equal(nodeRequests, 2, 'tarball + SHASUMS256.txt')

    // Re-install with a suitable system Node: nothing more is downloaded and the stale private runtime is dropped.
    const nodeDir = tempDir(t, 'kovo-system-node-')
    const systemNode = writeSystemNode(nodeDir, '22.3.0')
    const res = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: ref,
      PATH: `${nodeDir}:${process.env.PATH ?? '/usr/bin:/bin'}`,
    })
    assert.equal(res.code, 0, res.stderr)
    assert.match(res.stderr, new RegExp(`using your Node\\.js v22\\.3\\.0 at ${systemNode}`))
    assert.equal((await fx.requests()).filter(u => u.startsWith('/node/')).length, nodeRequests)
    assert.ok(
      !existsSync(join(kovo, 'runtime', 'node')),
      'the private runtime is not kept beside the system one',
    )

    // The shim runs the recorded system Node even when it is not on PATH.
    const shim = spawnSync(join(kovo, 'bin', 'kovo'), ['status', '--json'], {
      encoding: 'utf8',
      env: { HOME: home, PATH: '/usr/bin:/bin' },
    })
    assert.equal(shim.status, 0, shim.stderr)
    assert.deepEqual(readFileSync(join(home, 'node-argv.txt'), 'utf8').trim().split('\n'), [
      join(kovo, 'cli', 'bin', 'kovo.mjs'),
      'status',
      '--json',
    ])

    // A fresh home with a suitable Node never requests the Node tarball at all.
    const fresh = tempDir(t, 'kovo-installer-home-')
    const before = (await fx.requests()).length
    const again = runInstaller(fresh, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: ref,
      PATH: `${nodeDir}:${process.env.PATH ?? '/usr/bin:/bin'}`,
    })
    assert.equal(again.code, 0, again.stderr)
    assert.deepEqual((await fx.requests()).slice(before), [`/codeload/kovo-sh/kovo/tar.gz/${ref}`])
  },
)

mainTest(
  'the shim fails with one sentence naming the re-install command when the system Node is gone or too old',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t)
    const home = tempDir(t, 'kovo-installer-home-')
    const nodeDir = tempDir(t, 'kovo-system-node-')
    const systemNode = writeSystemNode(nodeDir, '20.11.0')
    const res = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: 'main',
      PATH: `${nodeDir}:${process.env.PATH ?? '/usr/bin:/bin'}`,
    })
    assert.equal(res.code, 0, res.stderr)
    const runShim = () =>
      spawnSync(join(home, '.kovo', 'bin', 'kovo'), ['status'], {
        encoding: 'utf8',
        env: { HOME: home, PATH: '/usr/bin:/bin' },
      })
    assert.equal(runShim().status, 0, 'exactly the minimum is new enough')

    const expected =
      `kovo: Node.js ${systemNode} is missing or older than 20.11.0; re-run the Kovo installer: ` +
      'curl -fsSL https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.sh | KOVO_INSTALL_REF=main sh\n'
    writeSystemNode(nodeDir, '20.10.9')
    rmSync(join(home, 'node-argv.txt'))
    const old = runShim()
    assert.equal(old.status, 1)
    assert.equal(old.stderr, expected)
    assert.ok(!existsSync(join(home, 'node-argv.txt')), 'the CLI never ran on the old Node')

    rmSync(systemNode)
    const gone = runShim()
    assert.equal(gone.status, 1)
    assert.equal(gone.stderr, expected)
  },
)

mainTest(
  'install.sh resolves the latest release tag and execs `kovo setup` with the remaining args',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t, { releaseTag: 'v1.2.3' })
    const home = tempDir(t, 'kovo-installer-home-')
    const res = runInstaller(home, fx, ['--json'], { SHELL: '/bin/zsh' })
    assert.equal(res.code, 0, res.stderr)
    assert.ok((await fx.requests()).includes('/codeload/kovo-sh/kovo/tar.gz/v1.2.3'))
    assert.deepEqual(readFileSync(join(home, 'node-argv.txt'), 'utf8').trim().split('\n'), [
      join(home, '.kovo', 'cli', 'bin', 'kovo.mjs'),
      'setup',
      '--json',
    ])
    assert.match(readFileSync(join(home, '.zshrc'), 'utf8'), /# >>> kovo >>>/)
  },
)

mainTest(
  'install.sh aborts before installing anything when the Node checksum does not match',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t)
    const home = tempDir(t, 'kovo-installer-home-')
    const res = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_REF: 'main',
      KOVO_INSTALL_TEST_NODE_SHA256: 'f'.repeat(64),
    })
    assert.equal(res.code, 1)
    assert.match(res.stderr, /does not match the hash pinned/)
    assert.ok(!existsSync(join(home, '.kovo', 'runtime')))
    assert.ok(!existsSync(join(home, '.kovo', 'cli')))
    assert.ok(!existsSync(join(home, '.bashrc')))
  },
)

mainTest(
  'install.sh refuses test URL overrides that are not loopback fixtures',
  { skip: posixOnly },
  async t => {
    const fx = await startFixture(t)
    const home = tempDir(t, 'kovo-installer-home-')
    const res = runInstaller(home, fx, ['--no-setup'], {
      KOVO_INSTALL_TEST_NODE_BASE_URL: 'https://example.invalid/dist',
    })
    assert.equal(res.code, 1)
    assert.match(res.stderr, /must be http:\/\/127\.0\.0\.1 fixtures/)
    assert.deepEqual(await fx.requests(), [])
  },
)

mainTest('install.sh rejects a malformed KOVO_INSTALL_REF', { skip: posixOnly }, async t => {
  const fx = await startFixture(t)
  const home = tempDir(t, 'kovo-installer-home-')
  const res = runInstaller(home, fx, ['--no-setup'], { KOVO_INSTALL_REF: '../../evil' })
  assert.equal(res.code, 1)
  assert.match(res.stderr, /not a valid git ref name/)
  assert.ok(!existsSync(join(home, '.kovo', 'cli')))
})
