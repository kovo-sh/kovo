/**
 * install/install.sh end to end against loopback fixtures: the default path installs `@kovo-sh/cli` from a fake npm
 * registry at the exact `latest` dist-tag version (real npm, `--ignore-scripts`, sha512 integrity), then runs
 * `npm audit signatures` and fails closed on an invalid signature; KOVO_INSTALL_REF keeps the GitHub source tarball
 * path; an npm failure stops with a clear error and never falls back to GitHub; non-loopback test overrides are refused.
 *
 * Hermetic: a temp HOME, a 127.0.0.1 fixture server, and a fake "pinned Node runtime" tarball whose `node` execs this
 * test's Node and whose `npm` execs the real npm (its `audit` is faked: a real `npm audit signatures` needs the
 * Sigstore TUF repo on the network). Never touches the real registry, GitHub or home dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'

import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const INSTALL_SH = join(ROOT, 'install', 'install.sh')
const INSTALL_PS1 = join(ROOT, 'install', 'install.ps1')
const CLI_PKG = join(ROOT, 'packages', 'cli')
const NODE_VERSION = /^NODE_VERSION='([^']+)'$/m.exec(readFileSync(INSTALL_SH, 'utf8'))?.[1] ?? ''
const LATEST = '0.0.7'
const VERSIONS = ['0.0.6', LATEST, '0.0.8-rc.1']

const sh = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`

function findNpmCli(): string | null {
  const bin = dirname(process.execPath)
  for (const candidate of [
    join(bin, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    join(bin, 'npm'),
  ]) {
    if (!existsSync(candidate)) continue
    const real = realpathSync(candidate)
    if (real.endsWith('.js')) return real
  }
  return null
}

const NPM_CLI = findNpmCli()
const skip =
  process.platform === 'win32'
    ? 'install.sh is POSIX-only'
    : process.getuid?.() === 0
      ? 'the installer refuses to run as root'
      : NPM_CLI === null
        ? 'no npm-cli.js beside this Node'
        : false

type Pack = { bytes: Buffer; integrity: string; shasum: string }
type Fixture = {
  dir: string
  server: Server
  base: string
  requests: string[]
  runtime: { name: string; bytes: Buffer; sha256: string }
  packs: Map<string, Pack>
  sourceTarball: Buffer
  oldNodeDir: string
}

let fx: Fixture

function tarGz(cwd: string, entry: string, out: string): Buffer {
  const res = spawnSync('tar', ['-czf', out, '-C', cwd, entry], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr)
  return readFileSync(out)
}

function writeExec(path: string, body: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

function buildFixtures(dir: string): Omit<Fixture, 'server' | 'base' | 'requests'> {
  // Fake pinned runtime: node-v<ver>-<os>-<arch>/bin/{node,npm} wrapping this test's real Node and npm.
  const os = process.platform === 'darwin' ? 'darwin' : 'linux'
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64'
  const dist = `node-v${NODE_VERSION}-${os}-${arch}`
  const rtRoot = join(dir, 'runtime-src')
  writeExec(
    join(rtRoot, dist, 'bin', 'node'),
    `#!/bin/sh\nif [ "$1" = --version ]; then echo v${NODE_VERSION}; exit 0; fi\nexec ${sh(process.execPath)} "$@"\n`,
  )
  writeExec(
    join(rtRoot, dist, 'bin', 'npm'),
    [
      '#!/bin/sh',
      'printf \'%s\\n\' "$*" >> "$KOVO_FAKE_NPM_LOG"',
      'if [ "$1" = audit ]; then',
      '  if [ "${KOVO_FAKE_AUDIT:-ok}" = invalid ]; then echo "1 package has an invalid registry signature" >&2; exit 1; fi',
      '  echo "audited 1 package"; exit 0',
      'fi',
      `exec ${sh(process.execPath)} ${sh(NPM_CLI!)} "$@"`,
      '',
    ].join('\n'),
  )
  const runtimeBytes = tarGz(rtRoot, dist, join(dir, `${dist}.tar.gz`))
  const runtime = {
    name: `${dist}.tar.gz`,
    bytes: runtimeBytes,
    sha256: createHash('sha256').update(runtimeBytes).digest('hex'),
  }

  // One npm tarball per published version (top dir `package/`, version stamped like release.yml does).
  const packs = new Map<string, Pack>()
  for (const version of VERSIONS) {
    const root = join(dir, `pack-${version}`)
    cpSync(CLI_PKG, join(root, 'package'), { recursive: true })
    const pkgPath = join(root, 'package', 'package.json')
    writeFileSync(
      pkgPath,
      `${JSON.stringify({ ...JSON.parse(readFileSync(pkgPath, 'utf8')), version }, null, 2)}\n`,
    )
    const bytes = tarGz(root, 'package', join(dir, `cli-${version}.tgz`))
    packs.set(version, {
      bytes,
      integrity: `sha512-${createHash('sha512').update(bytes).digest('base64')}`,
      shasum: createHash('sha1').update(bytes).digest('hex'),
    })
  }

  // GitHub codeload-style source tarball for the KOVO_INSTALL_REF path.
  const srcRoot = join(dir, 'source-src')
  cpSync(CLI_PKG, join(srcRoot, 'kovo-test-branch', 'packages', 'cli'), { recursive: true })
  const sourceTarball = tarGz(srcRoot, 'kovo-test-branch', join(dir, 'source.tar.gz'))

  // A `node` on PATH that is too old, so the installer takes the pinned-runtime path.
  const oldNodeDir = join(dir, 'old-node')
  writeExec(join(oldNodeDir, 'node'), '#!/bin/sh\necho 18.0.0\n')
  return { dir, runtime, packs, sourceTarball, oldNodeDir }
}

type Mode = { tamperTarball?: boolean; latest?: string }
const modes = new Map<string, Mode>()

function serve(req: { url?: string }, res: import('node:http').ServerResponse, base: string) {
  const raw = req.url ?? '/'
  const [scope, ...restParts] = raw.split('/').filter(Boolean)
  const mode = modes.get(scope) ?? {}
  const path = `/${decodeURIComponent(restParts.join('/'))}`
  const json = (body: unknown) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  const registry = `${base}/${scope}/registry`
  const distTags = { latest: mode.latest ?? LATEST, next: '0.0.8-rc.1' }
  if (path === '/registry/-/package/@kovo-sh/cli/dist-tags') return json(distTags)
  if (path === '/registry/@kovo-sh/cli') {
    const now = new Date().toISOString()
    const manifest = JSON.parse(readFileSync(join(CLI_PKG, 'package.json'), 'utf8'))
    return json({
      _id: '@kovo-sh/cli',
      name: '@kovo-sh/cli',
      'dist-tags': distTags,
      time: { created: now, modified: now, ...Object.fromEntries(VERSIONS.map(v => [v, now])) },
      versions: Object.fromEntries(
        VERSIONS.map(v => {
          const pack = fx.packs.get(v)!
          const dist = {
            tarball: `${registry}/tarballs/cli-${v}.tgz`,
            integrity: pack.integrity,
            shasum: pack.shasum,
          }
          return [v, { ...manifest, _id: `@kovo-sh/cli@${v}`, version: v, dist }]
        }),
      ),
    })
  }
  const tarball = /^\/registry\/tarballs\/cli-(.+)\.tgz$/.exec(path)
  if (tarball && fx.packs.has(tarball[1])) {
    const bytes = Buffer.from(fx.packs.get(tarball[1])!.bytes)
    if (mode.tamperTarball) bytes[bytes.length - 1] ^= 0xff
    res.writeHead(200, { 'content-type': 'application/octet-stream' })
    return res.end(bytes)
  }
  if (path === `/node/v${NODE_VERSION}/${fx.runtime.name}`) return res.end(fx.runtime.bytes)
  if (path === `/node/v${NODE_VERSION}/SHASUMS256.txt`)
    return res.end(`${fx.runtime.sha256}  ${fx.runtime.name}\n`)
  if (path === '/codeload/kovo-sh/kovo/tar.gz/test-branch') return res.end(fx.sourceTarball)
  res.writeHead(404, { 'content-type': 'application/json' })
  res.end('{"error":"not found"}')
}

let scopeSeq = 0
/** A fresh HOME plus a URL scope on the shared fixture server, so concurrent installs never share state. */
function newCase(mode: Mode = {}) {
  const scope = `case${(scopeSeq += 1)}`
  modes.set(scope, mode)
  const home = join(fx.dir, `home-${scope}`)
  mkdirSync(home)
  const base = `${fx.base}/${scope}`
  return {
    scope,
    home,
    log: join(fx.dir, `npm-${scope}.log`),
    urls: {
      KOVO_INSTALL_TEST_NODE_BASE_URL: `${base}/node`,
      KOVO_INSTALL_TEST_NODE_SHA256: fx.runtime.sha256,
      KOVO_INSTALL_TEST_CLI_BASE_URL: `${base}/codeload`,
      KOVO_INSTALL_TEST_NPM_REGISTRY_URL: `${base}/registry`,
    },
    requests: () =>
      fx.requests.filter(r => r.startsWith(`/${scope}/`)).map(r => r.slice(scope.length + 1)),
    npmLog: () =>
      existsSync(join(fx.dir, `npm-${scope}.log`))
        ? readFileSync(join(fx.dir, `npm-${scope}.log`), 'utf8')
        : '',
  }
}

function cleanEnv(): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined || /^npm_config_/i.test(k) || k.startsWith('KOVO_')) continue
    env[k] = v
  }
  return env
}

function runInstaller(t: TestContext, c: ReturnType<typeof newCase>, extra: Record<string, string> = {}) {
  const env = {
    ...cleanEnv(),
    HOME: c.home,
    SHELL: '/bin/sh',
    PATH: `${fx.oldNodeDir}:${process.env.PATH}`,
    KOVO_FAKE_NPM_LOG: c.log,
    ...c.urls,
    ...extra,
  }
  return spawnAsync(t, 'sh', [INSTALL_SH, '--no-setup'], { cwd: c.home, env, signal: t.signal })
}

describe('install.sh', { skip, concurrency: true }, () => {
  before(async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-installer-'))
    const requests: string[] = []
    const server = createServer((req, res) => {
      requests.push(req.url ?? '/')
      serve(req, res, fx.base)
    })
    await new Promise<void>(ok => server.listen(0, '127.0.0.1', ok))
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    fx = { ...buildFixtures(dir), server, base: `http://127.0.0.1:${address.port}`, requests }
  })
  after(async () => {
    const { server } = fx
    server.closeAllConnections()
    await new Promise(ok => server.close(ok))
    rmSync(fx.dir, { recursive: true, force: true })
  })

  test('default path installs @kovo-sh/cli from the registry at the exact `latest` version, then audits it', async (t) => {
    const c = newCase()
    const res = await runInstaller(t, c)
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stderr, /installed Kovo CLI \(@kovo-sh\/cli@0\.0\.7\)/)
    assert.match(res.stderr, /verified registry signatures for @kovo-sh\/cli@0\.0\.7/)

    const cliDir = join(c.home, '.kovo', 'cli')
    assert.equal(JSON.parse(readFileSync(join(cliDir, 'package.json'), 'utf8')).version, LATEST)
    assert.ok(
      !existsSync(join(cliDir, 'install.json')),
      'an npm install writes no git-ref metadata',
    )
    assert.ok(!existsSync(join(c.home, '.npm')), 'the npm cache stays inside ~/.kovo')
    assert.deepEqual(
      readdirSync(join(c.home, '.kovo')).filter(n => n.startsWith('.install-tmp.')),
      [],
    )

    const reqs = c.requests()
    // curl normalizes the escape to `%2F`; the registry accepts either case.
    assert.ok(
      reqs.some(r => r.toLowerCase() === '/registry/-/package/@kovo-sh%2fcli/dist-tags'),
      reqs.join('\n'),
    )
    assert.ok(reqs.includes('/registry/tarballs/cli-0.0.7.tgz'), reqs.join('\n'))
    assert.ok(
      !reqs.some(r => r.startsWith('/codeload/')),
      'never touches the GitHub source tarball',
    )
    assert.ok(!reqs.some(r => /cli-0\.0\.(6|8)/.test(r)), 'downloads only the exact latest version')

    const npmLog = c.npmLog()
    const install = npmLog.split('\n').find(l => l.startsWith('install '))
    assert.ok(install, npmLog)
    assert.match(install, /^install @kovo-sh\/cli@0\.0\.7 /)
    for (const flag of [
      '--ignore-scripts',
      '--save-exact',
      '--global=false',
      `--registry ${c.urls.KOVO_INSTALL_TEST_NPM_REGISTRY_URL}`,
    ]) {
      assert.ok(install.includes(flag), `npm install missing ${flag}: ${install}`)
    }
    assert.ok(
      install.includes(`--@kovo-sh:registry=${c.urls.KOVO_INSTALL_TEST_NPM_REGISTRY_URL}`),
      install,
    )
    assert.ok(
      npmLog.split('\n').some(l => l.startsWith('audit signatures ')),
      npmLog,
    )

    const version = spawnSync(join(c.home, '.kovo', 'bin', 'kovo'), ['--version'], {
      env: { ...cleanEnv(), HOME: c.home },
      encoding: 'utf8',
    })
    assert.equal(version.status, 0, version.stderr)
    assert.equal(version.stdout.trim(), LATEST)
  })

  test('KOVO_INSTALL_REF keeps the GitHub source tarball path and never asks the registry', async (t) => {
    const c = newCase()
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'test-branch' })
    assert.equal(res.status, 0, res.stderr)
    const reqs = c.requests()
    assert.ok(reqs.includes('/codeload/kovo-sh/kovo/tar.gz/test-branch'), reqs.join('\n'))
    assert.ok(!reqs.some(r => r.startsWith('/registry/')), reqs.join('\n'))
    assert.equal(c.npmLog(), '')
    const meta = JSON.parse(readFileSync(join(c.home, '.kovo', 'cli', 'install.json'), 'utf8'))
    assert.equal(meta.ref, 'test-branch')
  })

  test('an npm failure (sha512 integrity mismatch) stops with a clear error and never falls back to GitHub', async (t) => {
    const c = newCase({ tamperTarball: true })
    const marker = join(c.home, '.kovo', 'cli', 'previous-install')
    mkdirSync(dirname(marker), { recursive: true })
    writeFileSync(marker, 'keep')
    const res = await runInstaller(t, c)
    assert.notEqual(res.status, 0)
    assert.match(
      res.stderr,
      /npm could not install @kovo-sh\/cli@0\.0\.7 from http:\/\/127\.0\.0\.1:\d+\/case\d+\/registry/,
    )
    assert.match(res.stderr, /EINTEGRITY|integrity/i)
    assert.ok(!c.requests().some(r => r.startsWith('/codeload/')), 'no GitHub fallback')
    assert.ok(!c.npmLog().includes('audit signatures'))
    assert.equal(readFileSync(marker, 'utf8'), 'keep', 'the previous install is untouched')
  })

  test('an invalid registry signature from `npm audit signatures` fails closed', async (t) => {
    const c = newCase()
    const marker = join(c.home, '.kovo', 'cli', 'previous-install')
    mkdirSync(dirname(marker), { recursive: true })
    writeFileSync(marker, 'keep')
    const res = await runInstaller(t, c, { KOVO_FAKE_AUDIT: 'invalid' })
    assert.notEqual(res.status, 0)
    assert.match(res.stderr, /npm audit signatures could not verify @kovo-sh\/cli@0\.0\.7/)
    assert.equal(readFileSync(marker, 'utf8'), 'keep')
    assert.ok(!c.requests().some(r => r.startsWith('/codeload/')))
  })

  test('a user npm setting that hides the release is named, not bypassed', async (t) => {
    const c = newCase()
    writeFileSync(join(c.home, '.npmrc'), 'before=2000-01-01T00:00:00.000Z\n')
    const res = await runInstaller(t, c)
    assert.notEqual(res.status, 0)
    assert.match(res.stderr, /your npm config sets before=/)
    assert.match(res.stderr, /npm could not install @kovo-sh\/cli@0\.0\.7/)
    const install = c
      .npmLog()
      .split('\n')
      .find(l => l.startsWith('install '))
    assert.ok(install && !install.includes('--before'), 'the installer never overrides `before`')
  })

  test('a non-plain `latest` dist-tag is refused before npm runs', async (t) => {
    const c = newCase({ latest: '0.0.8-rc.1' })
    const res = await runInstaller(t, c)
    assert.notEqual(res.status, 0)
    assert.match(res.stderr, /has no plain X\.Y\.Z `latest` version \(got '0\.0\.8-rc\.1'\)/)
    assert.equal(c.npmLog(), '')
  })

  test('non-loopback test overrides are refused before any download', async (t) => {
    for (const key of [
      'KOVO_INSTALL_TEST_NPM_REGISTRY_URL',
      'KOVO_INSTALL_TEST_NODE_BASE_URL',
      'KOVO_INSTALL_TEST_CLI_BASE_URL',
    ]) {
      const c = newCase()
      const res = await runInstaller(t, c, { [key]: 'https://registry.example.test' })
      assert.equal(res.status, 1, key)
      assert.match(res.stderr, /KOVO_INSTALL_TEST_\* URLs must be http:\/\/127\.0\.0\.1 fixtures/)
      assert.deepEqual(c.requests(), [])
      assert.ok(!existsSync(join(c.home, '.kovo', 'cli')))
    }
  })
})

test('install.sh and install.ps1 pin the same runtime, registry, package and npm install hygiene', () => {
  const posix = readFileSync(INSTALL_SH, 'utf8')
  const win = readFileSync(INSTALL_PS1, 'utf8')
  const engines = JSON.parse(readFileSync(join(CLI_PKG, 'package.json'), 'utf8')).engines.node
  assert.equal(`>=${/^NODE_MIN_VERSION='([^']+)'$/m.exec(posix)?.[1]}`, engines)
  assert.equal(`>=${/\$NodeMinVersion = '([^']+)'/.exec(win)?.[1]}`, engines)
  assert.equal(/\$NodeVersion = '([^']+)'/.exec(win)?.[1], NODE_VERSION)
  for (const text of [posix, win]) {
    assert.ok(text.includes("'https://registry.npmjs.org'"))
    assert.ok(text.includes("'@kovo-sh/cli'"))
    assert.ok(
      text.includes('/-/package/') && text.includes('@kovo-sh%2fcli'),
      'reads the `latest` dist-tag',
    )
    assert.ok(text.includes('KOVO_INSTALL_TEST_NPM_REGISTRY_URL'))
    assert.ok(text.includes("'9.5.0'"))
    for (const flag of [
      '--ignore-scripts',
      '--save-exact',
      '--global=false',
      '--@kovo-sh:registry=',
    ]) {
      assert.ok(text.includes(flag), flag)
    }
    assert.ok(!text.includes('releases/latest'), 'no GitHub release lookup on the default path')
  }
})
