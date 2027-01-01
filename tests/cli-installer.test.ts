/**
 * install/install.sh end to end against loopback fixtures: the default path installs `@kovo-sh/cli` from a fake npm
 * registry at the exact `latest` dist-tag version (real npm, `--ignore-scripts`, sha512 integrity), then runs
 * `npm audit signatures` and fails closed on an invalid signature; KOVO_INSTALL_REF keeps the GitHub source tarball
 * path, at the commit whose two ghcr.io `sha-<commit>` server images are published (exact pair for main and tags,
 * `nearest_image` for a branch tip without images); an npm failure stops with a clear error and never falls back to
 * GitHub; non-loopback test overrides are refused.
 *
 * Hermetic: a temp HOME, a 127.0.0.1 fixture server, and a fake "pinned Node runtime" tarball whose `node` execs this
 * test's Node and whose `npm` execs the real npm (its `audit` is faked: a real `npm audit signatures` needs the
 * Sigstore TUF repo on the network). The same server fakes the GitHub commits API and the ghcr.io token and manifest
 * endpoints. Never touches the real registry, GitHub, ghcr.io or home dir.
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
  statSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { gunzipSync } from 'node:zlib'

import { addGuide, GUIDE_SOURCE, guideFiles } from './helpers/cli-guide.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const INSTALL_SH = join(ROOT, 'install', 'install.sh')
const INSTALL_PS1 = join(ROOT, 'install', 'install.ps1')
const CLI_PKG = join(ROOT, 'packages', 'cli')
const NODE_VERSION = /^NODE_VERSION='([^']+)'$/m.exec(readFileSync(INSTALL_SH, 'utf8'))?.[1] ?? ''
const WALK_MAX = Number(
  /^IMAGE_WALK_MAX_COMMITS='(\d+)'$/m.exec(readFileSync(INSTALL_SH, 'utf8'))?.[1],
)
const LATEST = '0.0.7'
/** Stands for a release, and a commit, from before `kovo guide`: it has no guide to ship. */
const OLDER = '0.0.6'
const VERSIONS = [OLDER, LATEST, '0.0.8-rc.1']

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
  olderSource: Buffer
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
    if (version !== OLDER) addGuide(join(root, 'package'))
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
  const olderSource = tarGz(srcRoot, 'kovo-test-branch', join(dir, 'older-source.tar.gz'))
  const docs = join(srcRoot, 'kovo-test-branch', 'docs')
  cpSync(GUIDE_SOURCE, join(docs, 'llms-install'), { recursive: true })
  cpSync(`${GUIDE_SOURCE}.md`, join(docs, 'llms-install.md'))
  const sourceTarball = tarGz(srcRoot, 'kovo-test-branch', join(dir, 'source.tar.gz'))

  // A `node` on PATH that is too old, so the installer takes the pinned-runtime path.
  const oldNodeDir = join(dir, 'old-node')
  writeExec(join(oldNodeDir, 'node'), '#!/bin/sh\necho 18.0.0\n')
  return { dir, runtime, packs, sourceTarball, olderSource, oldNodeDir }
}

/** One commit of the fake repo; `images` lists the ghcr.io images published as `sha-<commit>` for it. */
type FakeCommit = { sha: string; parents: string[]; images: string[] }
/** `log` is `git log <ref>` order (newest first, side-branch commits interleaved), as GitHub's commits API lists it. */
type FakeGit = { ref: string; tag: boolean; log: FakeCommit[] }
type Mode = { tamperTarball?: boolean; latest?: string; git?: FakeGit; olderSource?: boolean }
const modes = new Map<string, Mode>()
const BOTH = ['kovo', 'kovo-worker']
/** Smaller than the installer's first per_page=10, so a walk past the first page must ask GitHub again. */
const FAKE_GITHUB_PAGE = 4

const fakeSha = (label: string) => createHash('sha1').update(label).digest('hex')
const tagOf = (sha: string) => `sha-${sha}`
/** The start of every name an image of this commit can have. */
const tag7 = (sha: string) => `sha-${sha.slice(0, 7)}`
/** A linear first-parent chain, newest first: `images[i]` is what ghcr.io has for commit i. */
function linear(label: string, images: string[][]): FakeCommit[] {
  const shas = images.map((_, i) => fakeSha(`${label}-${i}`))
  return images.map((published, i) => ({
    sha: shas[i],
    parents: shas.slice(i + 1, i + 2),
    images: published,
  }))
}

function serveGit(
  req: import('node:http').IncomingMessage,
  url: URL,
  path: string,
  git: FakeGit | undefined,
  json: (body: unknown, status?: number) => void,
): boolean {
  if (!git) return false
  const repo = '/github/repos/kovo-sh/kovo'
  if (path.startsWith(`${repo}/git/ref/tags/`)) {
    const name = path.slice(`${repo}/git/ref/tags/`.length)
    if (git.tag && name === git.ref) json({ ref: `refs/tags/${name}` })
    else json({ message: 'Not Found' }, 404)
    return true
  }
  if (path === `${repo}/commits`) {
    const start = url.searchParams.get('sha')
    // The first list is short; only a walk that leaves it asks for longer ones, up to GitHub's maximum.
    const perPage = url.searchParams.get('per_page') ?? ''
    const isWalk = /^[0-9a-f]{40}$/.test(start ?? '')
    assert.ok(isWalk ? ['30', '90', '100'].includes(perPage) : perPage === '10', perPage)
    const at = start === git.ref ? 0 : git.log.findIndex(c => c.sha === start)
    if (at < 0) json({ message: `No commit found for SHA: ${start}` }, 404)
    else
      json(
        git.log
          .slice(at, at + FAKE_GITHUB_PAGE)
          .map(c => ({ sha: c.sha, parents: c.parents.map(sha => ({ sha })) })),
      )
    return true
  }
  if (path === '/ghcr/token') {
    const scope = /^repository:kovo-sh\/(kovo|kovo-worker):pull$/.exec(
      url.searchParams.get('scope') ?? '',
    )
    if (scope && url.searchParams.get('service') === 'ghcr.io') json({ token: `anon-${scope[1]}` })
    else json({ errors: [{ code: 'DENIED' }] }, 403)
    return true
  }
  const manifest =
    /^\/ghcr\/v2\/kovo-sh\/(kovo|kovo-worker)\/manifests\/sha-([0-9a-f]{40}|[0-9a-f]{7})$/.exec(
      path,
    )
  if (manifest) {
    const [, image, commit] = manifest
    // The labels of an image that has only a short name are read (`image-name-full-commit.test.mjs`); here none has one.
    const method = commit.length === 40 ? 'HEAD' : 'GET'
    const authorized = req.method === method && req.headers.authorization === `Bearer anon-${image}`
    const found = git.log.some(c => c.sha === commit && c.images.includes(image))
    json({}, !authorized ? 401 : found ? 200 : 404)
    return true
  }
  return false
}

function serve(
  req: import('node:http').IncomingMessage,
  res: import('node:http').ServerResponse,
  base: string,
) {
  const url = new URL(req.url ?? '/', base)
  const [scope, ...restParts] = url.pathname.split('/').filter(Boolean)
  const mode = modes.get(scope) ?? {}
  const path = `/${decodeURIComponent(restParts.join('/'))}`
  const json = (body: unknown, status = 200) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  if (serveGit(req, url, path, mode.git, json)) return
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
    // The time in the gzip header: no reader checks it, so the archive unpacks as before and only its checksum is wrong. npm
    // unpacks while it still computes the checksum, and an archive that does not unpack can fail on that first.
    if (mode.tamperTarball) bytes[4] ^= 0xff
    res.writeHead(200, { 'content-type': 'application/octet-stream' })
    return res.end(bytes)
  }
  if (path === `/node/v${NODE_VERSION}/${fx.runtime.name}`) return res.end(fx.runtime.bytes)
  if (path === `/node/v${NODE_VERSION}/SHASUMS256.txt`)
    return res.end(`${fx.runtime.sha256}  ${fx.runtime.name}\n`)
  const source = /^\/codeload\/kovo-sh\/kovo\/tar\.gz\/([0-9a-f]{40})$/.exec(path)
  if (source && mode.git?.log.some(c => c.sha === source[1]))
    return res.end(mode.olderSource ? fx.olderSource : fx.sourceTarball)
  res.writeHead(404, { 'content-type': 'application/json' })
  res.end('{"error":"not found"}')
}

/** Every file under `home`, by its mode and contents, without the path of that home. */
function filesIn(home: string): Record<string, string> {
  const files = readdirSync(home, { recursive: true, withFileTypes: true }).filter(e => e.isFile())
  return Object.fromEntries(
    files.map(({ parentPath, name }) => {
      const path = join(parentPath, name)
      const text = readFileSync(path, 'latin1').replaceAll(home, '<home>')
      return [relative(home, path), `${(statSync(path).mode & 0o777).toString(8)} ${text}`]
    }),
  )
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
      KOVO_INSTALL_TEST_GITHUB_API_URL: `${base}/github`,
      KOVO_INSTALL_TEST_GHCR_URL: `${base}/ghcr`,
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

function runInstaller(
  t: TestContext,
  c: ReturnType<typeof newCase>,
  extra: Record<string, string> = {},
) {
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

  test('default path installs @kovo-sh/cli from the registry at the exact `latest` version, then audits it', async t => {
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
      !reqs.some(r => /^\/(codeload|github|ghcr)\//.test(r)),
      'never touches GitHub or ghcr.io',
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

  const readMeta = (home: string) =>
    JSON.parse(readFileSync(join(home, '.kovo', 'cli', 'install.json'), 'utf8'))
  const sourceRequests = (c: ReturnType<typeof newCase>) =>
    c.requests().filter(r => r.startsWith('/codeload/'))
  const manifestRequests = (c: ReturnType<typeof newCase>, image: string) =>
    c
      .requests()
      .filter(r => new RegExp(`^/ghcr/v2/kovo-sh/${image}/manifests/sha-[0-9a-f]{40}$`).test(r))

  test('KOVO_INSTALL_REF: a branch tip with both images installs that exact commit from GitHub, never the registry', async t => {
    const log = linear('exact-tip', [BOTH, BOTH])
    const c = newCase({ git: { ref: 'test-branch', tag: false, log } })
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'test-branch' })
    assert.equal(res.status, 0, res.stderr)
    const tip = log[0].sha
    assert.deepEqual(readMeta(c.home), {
      ref: 'test-branch',
      commit: tip,
      server: { kind: 'exact', imageTag: tagOf(tip) },
    })
    assert.equal(
      readFileSync(join(c.home, '.kovo', 'cli', '.install-ref'), 'utf8').trim(),
      'test-branch',
    )
    assert.deepEqual(sourceRequests(c), [`/codeload/kovo-sh/kovo/tar.gz/${tip}`])
    assert.ok(!c.requests().some(r => r.startsWith('/registry/')), c.requests().join('\n'))
    assert.equal(c.npmLog(), '')
    assert.doesNotMatch(res.stderr, /skipped|warning/)
    assert.match(
      res.stderr,
      new RegExp(`installed Kovo CLI \\(test-branch @ ${tip.slice(0, 12)}\\)`),
    )

    // The package that was installed puts itself and the same Node.js in place in another home: the same files.
    const other = join(fx.dir, 'home-by-package')
    const download = join(other, '.kovo', 'download')
    mkdirSync(download, { recursive: true })
    const archive = join(fx.dir, fx.runtime.name)
    assert.equal(spawnSync('tar', ['-xzf', archive, '-C', download]).status, 0)
    const ownNode = join(download, fx.runtime.name.replace('.tar.gz', ''))
    const own = join(c.home, '.kovo', 'cli', 'bin', 'install.mjs')
    const args = [own, '--own-node', ownNode]
    const env = { ...cleanEnv(), HOME: other, SHELL: '/bin/sh' }
    const options = { cwd: other, env, signal: t.signal }
    const byPackage = await spawnAsync(t, join(ownNode, 'bin', 'node'), args, options)
    assert.equal(byPackage.status, 0, byPackage.stderr)
    assert.ok(byPackage.stderr.includes(`installed Kovo CLI (test-branch @ ${tip.slice(0, 12)})`))
    const [files, expected] = [filesIn(other), filesIn(c.home)]
    assert.match(expected['.kovo/bin/kovo'], /SYSTEM_NODE=''\n.*KOVO_INSTALL_REF=test-branch sh'/)
    assert.ok(expected['.kovo/runtime/node/bin/node'])
    assert.deepEqual(files, expected)
  })

  test('KOVO_INSTALL_REF: a tag skips a commit whose worker image is missing and installs the CLI from the published one', async t => {
    const log = linear('tag', [['kovo'], BOTH, BOTH])
    const c = newCase({ git: { ref: 'v9.9.9', tag: true, log } })
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'v9.9.9' })
    assert.equal(res.status, 0, res.stderr)
    const picked = log[1].sha
    assert.deepEqual(readMeta(c.home), {
      ref: 'v9.9.9',
      commit: picked,
      server: { kind: 'exact', imageTag: tagOf(picked) },
      behind: { newestCommit: log[0].sha, skipped: 1 },
    })
    assert.match(
      res.stderr,
      new RegExp(
        `skipped 1 newer commit on v9\\.9\\.9 whose server images are still building; installing ${picked.slice(0, 7)}`,
      ),
    )
    assert.deepEqual(sourceRequests(c), [`/codeload/kovo-sh/kovo/tar.gz/${picked}`])
  })

  test('KOVO_INSTALL_REF=main walks first-parent history to an older published commit and installs the CLI from it', async t => {
    const [m0, side, p1, p2, p3, p4, p5] = ['m0', 'side', 'p1', 'p2', 'p3', 'p4', 'p5'].map(n =>
      fakeSha(`main-${n}`),
    )
    // git log order interleaves a merged side-branch commit; it has images but main was never at it.
    const log: FakeCommit[] = [
      { sha: m0, parents: [p1, side], images: [] },
      { sha: side, parents: [p2], images: BOTH },
      { sha: p1, parents: [p2], images: ['kovo-worker'] },
      { sha: p2, parents: [p3], images: [] },
      { sha: p3, parents: [p4], images: [] },
      { sha: p4, parents: [p5], images: BOTH },
      { sha: p5, parents: [], images: BOTH },
    ]
    const c = newCase({ git: { ref: 'main', tag: false, log } })
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'main' })
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(readMeta(c.home), {
      ref: 'main',
      commit: p4,
      server: { kind: 'exact', imageTag: tagOf(p4) },
      behind: { newestCommit: m0, skipped: 4 },
    })
    assert.match(
      res.stderr,
      /skipped 4 newer commits on main whose server images are still building/,
    )
    assert.deepEqual(sourceRequests(c), [`/codeload/kovo-sh/kovo/tar.gz/${p4}`])
    assert.ok(
      !c.requests().some(r => r.includes(tag7(side))),
      'never considers the side-branch commit',
    )
    assert.ok(!c.requests().some(r => r.includes('/git/ref/tags/')), 'main needs no tag lookup')
    assert.ok(
      c.requests().some(r => r.startsWith(`/github/repos/kovo-sh/kovo/commits?sha=${p3}&`)),
      'asks GitHub for the next page once the first-parent chain leaves the first one',
    )
  })

  test('the installer ends with the command that prints the guide it installed, and an older Kovo gets the address of its own', async t => {
    const log = linear('guide', [[], ['kovo'], BOTH])
    const cases: { ref: string | null; tag: boolean; version: string }[] = [
      { ref: 'main', tag: false, version: log[2].sha },
      { ref: 'v9.9.9', tag: true, version: log[2].sha },
      { ref: 'test-branch', tag: false, version: log[0].sha },
      { ref: null, tag: false, version: `v${OLDER}` },
    ]
    const pages = guideFiles()
    const install = async (ref: string | null, tag: boolean, older: boolean) => {
      const git = ref === null ? {} : { git: { ref, tag, log } }
      const c = newCase({ ...git, ...(older ? { olderSource: true, latest: OLDER } : {}) })
      const res = await runInstaller(t, c, ref === null ? {} : { KOVO_INSTALL_REF: ref })
      assert.equal(res.status, 0, res.stderr)
      return { home: c.home, said: res.stderr }
    }
    await Promise.all(
      cases.flatMap(({ ref, tag, version }) => [
        install(ref, tag, false).then(async ({ home, said }) => {
          assert.match(
            said,
            /go on with the guide of this Kovo, unless you have read it already \(then do not open it again\):\nkovo-install: {5}~\/\.kovo\/bin\/kovo guide\n/,
          )
          assert.doesNotMatch(said, /docs\/llms-install/)
          const guide = join(home, '.kovo', 'cli', 'guide')
          assert.deepEqual(readdirSync(guide).toSorted(), pages.toSorted())
          for (const page of pages)
            assert.ok(
              readFileSync(join(guide, page)).equals(readFileSync(join(GUIDE_SOURCE, page))),
            )
          const kovo = (...args: string[]) =>
            spawnAsync(t, join(home, '.kovo', 'bin', 'kovo'), args, {
              cwd: home,
              env: { ...cleanEnv(), HOME: home },
              signal: t.signal,
            })
          const printed = await kovo('guide')
          assert.ok(printed.stdout.endsWith(readFileSync(join(guide, 'guide.md'), 'utf8')))
          assert.ok(printed.stdout.split('\n')[0].includes(join(guide, 'guide.md')))
          const status = JSON.parse((await kovo('status', '--json')).stdout)
          assert.equal(status.data.guide.command, '~/.kovo/bin/kovo guide')
        }),
        install(ref, tag, true).then(({ home, said }) => {
          const guide = `https://raw.githubusercontent.com/kovo-sh/kovo/${version}/docs/llms-install.md`
          assert.ok(said.includes(`guide for this version:\nkovo-install:     ${guide}\n`), said)
          assert.doesNotMatch(said, /kovo guide/)
          assert.ok(!existsSync(join(home, '.kovo', 'cli', 'guide')))
        }),
      ]),
    )
  })

  test('KOVO_INSTALL_REF: a branch tip without images keeps its CLI and pins the nearest published ancestor', async t => {
    const log = linear('feature', [[], ['kovo-worker'], BOTH, BOTH])
    const c = newCase({ git: { ref: 'feature/x', tag: false, log } })
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'feature/x' })
    assert.equal(res.status, 0, res.stderr)
    const [tip, , nearest] = log.map(l => l.sha)
    assert.deepEqual(readMeta(c.home), {
      ref: 'feature/x',
      commit: tip,
      server: { kind: 'nearest_image', imageTag: tagOf(nearest), imageCommit: nearest },
    })
    assert.match(
      res.stderr,
      new RegExp(
        `warning: feature/x \\(${tip.slice(0, 7)}\\) has no published server image, so the server is older than the CLI`,
      ),
    )
    assert.deepEqual(sourceRequests(c), [`/codeload/kovo-sh/kovo/tar.gz/${tip}`])
  })

  test('KOVO_INSTALL_REF: no published commit within the walk bound fails clearly, naming the ref', async t => {
    assert.ok(WALK_MAX > 0, 'install.sh names its walk bound')
    const images = [...Array.from({ length: WALK_MAX }, () => []), BOTH]
    const log = linear('unpublished', images)
    const c = newCase({ git: { ref: 'main', tag: false, log } })
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'main' })
    assert.equal(res.status, 1, res.stderr)
    assert.match(
      res.stderr,
      new RegExp(
        `error: none of the newest ${WALK_MAX} first-parent commits of main has both ghcr\\.io/kovo-sh/kovo`,
      ),
    )
    assert.equal(manifestRequests(c, 'kovo').length, WALK_MAX)
    assert.ok(!c.requests().some(r => r.includes(tag7(log[WALK_MAX].sha))), 'stops at the bound')
    assert.deepEqual(sourceRequests(c), [])
    assert.ok(!existsSync(join(c.home, '.kovo', 'cli')))
  })

  test("KOVO_INSTALL_REF naming no GitHub ref stops with GitHub's answer", async t => {
    const c = newCase({ git: { ref: 'main', tag: false, log: linear('x', [BOTH]) } })
    const res = await runInstaller(t, c, { KOVO_INSTALL_REF: 'no-such-branch' })
    assert.equal(res.status, 1, res.stderr)
    assert.match(
      res.stderr,
      /GitHub could not list the commits of no-such-branch in kovo-sh\/kovo \(HTTP 404: No commit found for SHA: no-such-branch\)/,
    )
    assert.deepEqual(sourceRequests(c), [])
  })

  test('an npm failure (sha512 integrity mismatch) stops with a clear error and never falls back to GitHub', async t => {
    const c = newCase({ tamperTarball: true })
    const served = await fetch(
      `${c.urls.KOVO_INSTALL_TEST_NPM_REGISTRY_URL}/tarballs/cli-${LATEST}.tgz`,
    )
    const [damaged, whole] = [Buffer.from(await served.arrayBuffer()), fx.packs.get(LATEST)!.bytes]
    assert.ok(!damaged.equals(whole))
    assert.deepEqual(gunzipSync(damaged), gunzipSync(whole), 'only the checksum tells')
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

  test('an invalid registry signature from `npm audit signatures` fails closed', async t => {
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

  test('a user npm setting that hides the release is named, not bypassed', async t => {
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

  test('a non-plain `latest` dist-tag is refused before npm runs', async t => {
    const c = newCase({ latest: '0.0.8-rc.1' })
    const res = await runInstaller(t, c)
    assert.notEqual(res.status, 0)
    assert.match(res.stderr, /has no plain X\.Y\.Z `latest` version \(got '0\.0\.8-rc\.1'\)/)
    assert.equal(c.npmLog(), '')
  })

  test('non-loopback test overrides are refused before any download', async t => {
    for (const key of [
      'KOVO_INSTALL_TEST_NPM_REGISTRY_URL',
      'KOVO_INSTALL_TEST_NODE_BASE_URL',
      'KOVO_INSTALL_TEST_CLI_BASE_URL',
      'KOVO_INSTALL_TEST_GITHUB_API_URL',
      'KOVO_INSTALL_TEST_GHCR_URL',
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
    for (const key of ['KOVO_INSTALL_TEST_GITHUB_API_URL', 'KOVO_INSTALL_TEST_GHCR_URL']) {
      assert.ok(text.includes(key), key)
    }
  }
})

test('install.sh and install.ps1 embed the same server-image commit picker and walk bound', () => {
  const posix = readFileSync(INSTALL_SH, 'utf8')
  const win = readFileSync(INSTALL_PS1, 'utf8').replaceAll('\r\n', '\n')
  const posixJs = /<<'PICK_JS'\n([\s\S]*?\n)PICK_JS\n/.exec(posix)?.[1]
  const winJs = /\$pickJs = @'\n([\s\S]*?\n)'@\n/.exec(win)?.[1]
  assert.ok(posixJs && posixJs.includes('first-parent'), 'install.sh embeds the picker')
  assert.equal(winJs, posixJs)
  assert.equal(/\$ImageWalkMaxCommits = '(\d+)'/.exec(win)?.[1], String(WALK_MAX))
  assert.ok(!win.includes('Get-ZipCommit'), 'the commit comes from the picker, not the zip comment')
})

test('install.ps1 reads zip entries through a throwing call and removes a ~\\.kovo it created on failure', () => {
  const win = readFileSync(INSTALL_PS1, 'utf8')
  assert.ok(
    win.includes('@($archive.get_Entries())'),
    'a swallowed getter exception must not look like an empty ref',
  )
  assert.ok(!win.includes('$archive.Entries'), 'no swallowing property read of the zip entries')
  assert.match(win, /source archive of \$installLabel is unreadable on Windows/)
  assert.match(win, /if \(-not \$installed -and -not \$kovoExisted/)
})
