// Which Node.js and npm install/install.sh uses, and what it says when none works: the real script against a 127.0.0.1
// fixture server, a temp HOME and a PATH that holds only the tools each case names. `uname` and `ldd` are fakes, so the
// musl cases run on any host. Never touches nodejs.org, the npm registry or the real home dir.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  accessSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'

import { reinstallCommand } from '../packages/cli/src/install-behind.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const INSTALL_SH = join(ROOT, 'install', 'install.sh')
const CLI_PKG = join(ROOT, 'packages', 'cli')
const SCRIPT = readFileSync(INSTALL_SH, 'utf8')
const pin = name => new RegExp(`^${name}='([^']+)'$`, 'm').exec(SCRIPT)?.[1] ?? assert.fail(name)
const NODE_VERSION = pin('NODE_VERSION')
const NODE_MIN = pin('NODE_MIN_VERSION')
const CLI_VERSION = JSON.parse(readFileSync(join(CLI_PKG, 'package.json'), 'utf8')).version
const CANNOT_RUN =
  'kovo-install: error: This computer cannot run the Node.js that Kovo downloads. ' +
  `Install Node.js ${NODE_MIN} or newer and npm with your system's package manager, then run this again.\n`

const skip =
  process.platform === 'win32'
    ? 'install.sh is POSIX-only'
    : process.getuid?.() === 0
      ? 'the installer refuses to run as root'
      : false

// Everything install.sh and the `kovo` launcher call, except uname, ldd, curl, wget, node and npm.
const TOOLS =
  'sh env awk basename cat chmod cp cut dirname grep gzip head id mkdir mv rm rmdir sed tar tr'.split(
    ' ',
  )

const sh = s => `'${s.replaceAll("'", `'\\''`)}'`
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function hostTool(name) {
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    try {
      accessSync(join(dir, name), constants.X_OK)
      return join(dir, name)
    } catch {
      continue
    }
  }
  return null
}

function writeExec(path, body) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, body, { mode: 0o755 })
}

/** A `node` that reports `version` and its own path, and otherwise is this test's Node, without what `gone` names. */
function fakeNode(path, version = '24.1.0', gone = '') {
  writeExec(
    path,
    `#!/bin/sh
case "$*" in
  --version) echo v${version}; exit ;;
  '-p process.versions.node') echo ${version}; exit ;;
  '-p process.execPath') echo ${sh(path)}; exit ;;
esac
exec ${sh(process.execPath)} ${gone === '' ? '' : `--import ${sh(`data:text/javascript,import http from "node:http";delete http.${gone}`)}`} "$@"
`,
  )
}

/** An `npm` that installs packages/cli of this checkout, and logs its own path and the Node it runs with. */
function fakeNpm(path, log) {
  writeExec(
    path,
    `#!/bin/sh
printf '%s %s %s\\n' ${sh(path)} "$(command -v node)" "$1" >> ${sh(log)}
case "$1" in
  --version) echo 11.0.0; exit ;;
  install) ;;
  *) exit 0 ;;
esac
while [ "$1" != --prefix ]; do shift; done
mkdir -p "$2/node_modules/@kovo-sh"
cp -R ${sh(CLI_PKG)} "$2/node_modules/@kovo-sh/cli"
`,
  )
}

let dir
let base
const server = createServer((req, res) => {
  const [, scope, ...rest] = decodeURIComponent(req.url ?? '/').split('/')
  const c = cases.get(scope)
  const path = rest.join('/')
  c?.requests.push(path)
  const body = c?.files.get(path)
  if (body === undefined) res.writeHead(404)
  res.end(body)
})

const cases = new Map()

/**
 * One computer: its CPU, C library and downloader, with a HOME and a PATH folder of its own.
 * @param {{ machine?: string, libc?: 'glibc' | 'musl', downloader?: 'curl' | 'wget' }} [system]
 */
function computer({ machine = 'x86_64', libc = 'glibc', downloader = 'curl' } = {}) {
  const scope = `c${cases.size}`
  const root = join(dir, scope)
  const [home, bin, log] = [join(root, 'home'), join(root, 'bin'), join(root, 'npm.log')]
  mkdirSync(home, { recursive: true })
  mkdirSync(bin)
  const sums = hostTool('sha256sum') ? 'sha256sum' : 'shasum'
  for (const tool of [...TOOLS, sums]) {
    symlinkSync(hostTool(tool) ?? assert.fail(`this host has no ${tool}`), join(bin, tool))
  }
  writeExec(
    join(bin, 'uname'),
    `#!/bin/sh\nif [ "$1" = -m ]; then echo ${machine}; else echo Linux; fi\n`,
  )
  writeExec(
    join(bin, 'ldd'),
    libc === 'musl'
      ? `#!/bin/sh\nprintf 'musl libc (${machine})\\nVersion 1.2.5\\n' >&2\nexit 1\n`
      : '#!/bin/sh\necho "ldd (GNU libc) 2.41"\n',
  )
  const curl = hostTool('curl') ?? assert.fail('this host has no curl')
  if (downloader === 'curl') symlinkSync(curl, join(bin, 'curl'))
  // `wget -q -O <file or -> <url>`, the one form install.sh uses.
  else writeExec(join(bin, 'wget'), `#!/bin/sh\nexec ${sh(curl)} -fsS -o "$3" "$4"\n`)

  const files = new Map([
    ['registry/-/package/@kovo-sh/cli/dist-tags', JSON.stringify({ latest: CLI_VERSION })],
  ])
  const c = { requests: [], files }
  cases.set(scope, c)
  const urls = {
    KOVO_INSTALL_TEST_NODE_BASE_URL: `${base}/${scope}/node`,
    KOVO_INSTALL_TEST_NPM_REGISTRY_URL: `${base}/${scope}/registry`,
  }
  const env = path => ({ HOME: home, SHELL: '/bin/sh', PATH: path.join(delimiter) })
  return {
    root,
    home,
    bin,
    log,
    nodeRequests: () => c.requests.filter(r => r.startsWith('node/')),
    npmLog: () => (existsSync(log) ? readFileSync(log, 'utf8') : ''),
    /** Publish a Node.js build whose `bin/node` is `node`; returns the hash the installer must be told to expect. */
    publish(platform, node, shasum) {
      const dist = `node-v${NODE_VERSION}-${platform}`
      const src = join(root, 'dist')
      writeExec(join(src, dist, 'bin', 'node'), node)
      fakeNpm(join(src, dist, 'bin', 'npm'), log)
      const tar = spawnSync('tar', ['-czf', join(root, 'node.tgz'), '-C', src, dist])
      assert.equal(tar.status, 0, String(tar.stderr))
      const bytes = readFileSync(join(root, 'node.tgz'))
      files.set(`node/v${NODE_VERSION}/${dist}.tar.gz`, bytes)
      files.set(
        `node/v${NODE_VERSION}/SHASUMS256.txt`,
        `${shasum ?? sha256(bytes)}  ${dist}.tar.gz\n`,
      )
      return { KOVO_INSTALL_TEST_NODE_SHA256: sha256(bytes) }
    },
    install: (t, path = [], extra = {}) =>
      spawnAsync(t, 'sh', [INSTALL_SH, '--no-setup'], {
        cwd: home,
        env: { ...env([...path, bin]), ...urls, ...extra },
        signal: t.signal,
      }),
    kovo: (t, path = []) =>
      spawnAsync(t, join(home, '.kovo', 'bin', 'kovo'), ['--version'], {
        cwd: home,
        env: env([...path, bin]),
        signal: t.signal,
      }),
  }
}

/** The pinned build, working: `--version` answers with the pinned version. */
const WORKING_NODE = `#!/bin/sh
if [ "$1" = --version ]; then echo v${NODE_VERSION}; exit; fi
exec ${sh(process.execPath)} "$@"
`

describe('install.sh picks a Node.js that works', { skip, concurrency: true }, () => {
  before(async () => {
    dir = mkdtempSync(join(tmpdir(), 'kovo-node-choice-'))
    await new Promise(ok => server.listen(0, '127.0.0.1', () => ok(undefined)))
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    base = `http://127.0.0.1:${address.port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise(ok => server.close(ok))
    rmSync(dir, { recursive: true, force: true })
  })

  test("a downloaded Node.js that prints why it cannot start: the system's words, then what to do", async t => {
    const c = computer()
    const why = 'Could not start dynamically linked executable\nSee https://system.example/why'
    const hash = c.publish('linux-x64', `#!/bin/sh\necho ${sh(why)} >&2\nexit 127\n`)
    const res = await c.install(t, [], hash)
    assert.equal(res.status, 1, res.stderr)
    assert.ok(res.stderr.endsWith(`${why}\n${CANNOT_RUN}`), res.stderr)
    assert.deepEqual(readdirSync(c.home), [], 'nothing is left behind')
  })

  test("a downloaded Node.js whose loader is missing: the shell's own error is shown", async t => {
    const c = computer()
    const hash = c.publish('linux-x64', '#!/no/such/loader\n')
    const res = await c.install(t, [], hash)
    assert.equal(res.status, 1, res.stderr)
    assert.match(res.stderr, /bin\/node: .*(not found|No such file|bad interpreter)/i)
    assert.ok(res.stderr.endsWith(CANNOT_RUN), res.stderr)
    assert.deepEqual(readdirSync(c.home), [])
  })

  test('a silent crash names the exit code, and a long loader error is shortened with a count', async t => {
    const silent = computer()
    const crash = await silent.install(t, [], silent.publish('linux-x64', '#!/bin/sh\nexit 132\n'))
    assert.equal(crash.status, 1)
    assert.ok(crash.stderr.endsWith(`stopped with exit code 132\n${CANNOT_RUN}`), crash.stderr)

    const loud = computer()
    const lines = Array.from({ length: 40 }, (_, i) => `symbol ${i} not found`)
    const node = `#!/bin/sh\ncat >&2 <<'E'\n${lines.join('\n')}\nE\nexit 127\n`
    const res = await loud.install(t, [], loud.publish('linux-x64', node))
    const shown = `${lines.slice(0, 5).join('\n')}\n(35 more lines)\n${CANNOT_RUN}`
    assert.ok(res.stderr.endsWith(shown), res.stderr)
  })

  test('a failed install keeps what an earlier one left in ~/.kovo', async t => {
    const c = computer()
    const kept = join(c.home, '.kovo', 'cli', 'earlier')
    mkdirSync(dirname(kept), { recursive: true })
    writeFileSync(kept, 'keep')
    const res = await c.install(t, [], c.publish('linux-x64', '#!/bin/sh\nexit 1\n'))
    assert.equal(res.status, 1)
    assert.equal(readFileSync(kept, 'utf8'), 'keep')
    assert.deepEqual(readdirSync(join(c.home, '.kovo')), ['cli'])
  })

  test('npm on PATH in another folder is used with the installed Node.js, without a download', async t => {
    const c = computer()
    const [nodeDir, npmDir] = [join(c.root, 'node-only'), join(c.root, 'npm-only')]
    fakeNode(join(nodeDir, 'node'))
    fakeNpm(join(npmDir, 'npm'), c.log)
    const res = await c.install(t, [npmDir, nodeDir])
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(c.nodeRequests(), [])
    assert.ok(
      c.npmLog().includes(`${join(npmDir, 'npm')} ${join(nodeDir, 'node')} install\n`),
      c.npmLog(),
    )
  })

  test('an installed Node.js whose only npm does not run: Kovo downloads its own', async t => {
    const c = computer()
    const [nodeDir, npmDir] = [join(c.root, 'node-only'), join(c.root, 'broken-npm')]
    fakeNode(join(nodeDir, 'node'))
    writeExec(join(npmDir, 'npm'), '#!/bin/sh\necho 11.0.0\nexit 1\n')
    const res = await c.install(t, [npmDir, nodeDir], c.publish('linux-x64', WORKING_NODE))
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stderr, /has no working npm; using Kovo's own Node\.js/)
    assert.ok(existsSync(join(c.home, '.kovo', 'runtime', 'node', 'bin', 'node')))
  })

  test('behind a proxy, an installed Node.js that cannot use one is left alone: Kovo downloads its own', async t => {
    const PROXY = 'http://wanda:secret@127.0.0.1:1'
    const [c, noProxy, able] = [computer(), computer(), computer()]
    const nodeDir = at => {
      fakeNpm(join(at.root, 'installed', 'npm'), at.log)
      return join(at.root, 'installed')
    }
    for (const at of [c, noProxy])
      fakeNode(join(nodeDir(at), 'node'), '22.20.0', 'setGlobalProxyFromEnv')
    fakeNode(join(nodeDir(able), 'node'))
    // Only for https, so the downloads of this test (http) do not use it.
    const old = await c.install(t, [nodeDir(c)], {
      ...c.publish('linux-x64', WORKING_NODE),
      HTTPS_PROXY: PROXY,
    })
    assert.equal(old.status, 0, old.stderr)
    assert.match(
      old.stderr,
      /your Node\.js v22\.20\.0 at \S+ is too old to use your proxy; using Kovo's own Node\.js/,
    )
    assert.ok(existsSync(join(c.home, '.kovo', 'runtime', 'node', 'bin', 'node')))
    assert.doesNotMatch(old.stdout + old.stderr, /secret/)

    for (const [at, extra] of [
      [noProxy, {}],
      [able, { https_proxy: PROXY }],
    ]) {
      const res = await at.install(t, [nodeDir(at)], extra)
      assert.equal(res.status, 0, res.stderr)
      assert.match(res.stderr, /\(no download needed\)/)
    }
  })

  test('when the saved Node.js is gone, kovo runs on the one on PATH, and else asks for the installer', async t => {
    const c = computer()
    const [saved, newer, old] = ['v24.1.0', 'v24.2.0', 'v18.0.0'].map(v => join(c.root, v))
    fakeNode(join(saved, 'node'))
    fakeNpm(join(saved, 'npm'), c.log)
    fakeNode(join(newer, 'node'), '24.2.0')
    writeExec(join(old, 'node'), '#!/bin/sh\nexit 1\n') // what the launcher's version check answers for an old Node.js
    const res = await c.install(t, [saved])
    assert.equal(res.status, 0, res.stderr)
    rmSync(saved, { recursive: true })

    const [onPath, none, tooOld] = await Promise.all([
      c.kovo(t, [newer]),
      c.kovo(t),
      c.kovo(t, [old]),
    ])
    assert.equal(onPath.status, 0, onPath.stderr)
    assert.ok(onPath.stdout.startsWith(CLI_VERSION), onPath.stdout)
    for (const gone of [none, tooOld]) {
      assert.equal(gone.status, 1)
      assert.ok(
        gone.stderr.startsWith(
          `kovo: Node.js ${join(saved, 'node')} is missing or older than ${NODE_MIN}; ` +
            're-run the Kovo installer: curl -fsSL https://',
        ),
        gone.stderr,
      )
    }
  })

  test('musl x64 downloads the musl build and checks it against its own pinned hash', async t => {
    const good = computer({ libc: 'musl' })
    const res = await good.install(t, [], good.publish('linux-x64-musl', WORKING_NODE))
    assert.equal(res.status, 0, res.stderr)
    const file = `node-v${NODE_VERSION}-linux-x64-musl.tar.gz`
    assert.deepEqual(good.nodeRequests(), [
      `node/v${NODE_VERSION}/${file}`,
      `node/v${NODE_VERSION}/SHASUMS256.txt`,
    ])

    // Without the test hash, the pinned one decides: these bytes are not the official build.
    const pinned = pin('NODE_SHA256_LINUX_X64_MUSL')
    assert.notEqual(pinned, pin('NODE_SHA256_LINUX_X64'))
    const bad = computer({ libc: 'musl' })
    bad.publish('linux-x64-musl', WORKING_NODE, pinned)
    const refused = await bad.install(t)
    assert.equal(refused.status, 1)
    assert.ok(
      refused.stderr.includes(`checksum mismatch for ${file} (expected ${pinned}, got `),
      refused.stderr,
    )
    assert.deepEqual(readdirSync(bad.home), [])
  })

  test('musl arm64 has no official build: the message, no download, and an installed Node.js still works', async t => {
    const c = computer({ libc: 'musl', machine: 'aarch64' })
    const res = await c.install(t)
    assert.equal(res.status, 1)
    assert.ok(res.stderr.endsWith(`for linux-arm64-musl\n${CANNOT_RUN}`), res.stderr)
    assert.deepEqual(c.nodeRequests(), [])
    assert.deepEqual(readdirSync(c.home), [])

    const nodeDir = join(c.root, 'packaged')
    fakeNode(join(nodeDir, 'node'))
    fakeNpm(join(nodeDir, 'npm'), c.log)
    const again = await c.install(t, [nodeDir])
    assert.equal(again.status, 0, again.stderr)
  })

  test('without curl the installer downloads with wget, and the printed commands use it', async t => {
    const c = computer({ downloader: 'wget' })
    const res = await c.install(t, [], c.publish('linux-x64', WORKING_NODE))
    assert.equal(res.status, 0, res.stderr)
    rmSync(join(c.home, '.kovo', 'runtime'), { recursive: true })
    const gone = await c.kovo(t)
    assert.equal(gone.status, 1)
    assert.match(gone.stderr, /re-run the Kovo installer: wget -qO- https:\S+install\.sh \| sh\n$/)

    const command = path => reinstallCommand({ platform: 'linux', env: { PATH: path } }, 'main')
    const line = 'https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.sh'
    const rest = `${line} | KOVO_INSTALL_REF=main sh -s -- --no-setup`
    assert.equal(command(c.bin), `wget -qO- ${rest}`)
    assert.equal(command(computer().bin), `curl -fsSL ${rest}`)
    assert.equal(command(''), `curl -fsSL ${rest}`, 'neither is there: the usual command')
  })
})

test('the Windows launcher also falls back to the node.exe on PATH, never one in the current folder', () => {
  const win = readFileSync(join(ROOT, 'install', 'install.ps1'), 'utf8')
  const saved = win.indexOf(`'if not exist "%SYSTEM_NODE%" goto onpath'`)
  const onPath = win.indexOf(`'for %%N in (node.exe) do set "PATH_NODE=%%~$PATH:N"'`)
  const stale = win.indexOf(`'if not defined PATH_NODE goto stale'`)
  assert.ok(saved > 0 && saved < onPath && onPath < stale)
  assert.match(win, /"`"%PATH_NODE%`" -e `"\$nodeOk`" >nul 2>&1 \|\| goto stale"/)
})
