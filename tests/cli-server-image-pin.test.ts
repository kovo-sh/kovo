// The CLI runs the server image its install pins (install.json `server`, else the release of its own version) and
// refuses a running server that is not that image. Docker is a fake runner; no real engine, network or home dir.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const version = await load('src/version.mjs')
const stack = await load('src/stack.mjs')
const serverPin = await load('src/server-pin.mjs')
const util = await load('src/util.mjs')

const CLI_COMMIT = 'a'.repeat(7) + '1'.repeat(33)
const IMAGE_COMMIT = 'b'.repeat(7) + '2'.repeat(33)
const OTHER_COMMIT = 'c'.repeat(40)
const REVISION = 'org.opencontainers.image.revision'
const VERSION = 'org.opencontainers.image.version'

const install = (record: object) =>
  version.parseInstallMetadata({ json: JSON.stringify(record), ref: null })
const EXACT = install({
  ref: 'agent/branch',
  commit: CLI_COMMIT,
  server: { kind: 'exact', imageTag: 'sha-aaaaaaa' },
})
const NEAREST = install({
  ref: 'agent/branch',
  commit: CLI_COMMIT,
  server: { kind: 'nearest_image', imageTag: 'sha-bbbbbbb', imageCommit: IMAGE_COMMIT },
})

function tempHome(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-server-pin-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'stack')
}

type Call = { args: string[] }

/** A fake engine whose running `kovo` container carries `labels` (null = `docker inspect` fails). */
function fakeDocker(labels: Record<string, string> | null) {
  const calls: Call[] = []
  const runner = async (command: string, args: string[]) => {
    assert.equal(command, 'docker')
    calls.push({ args })
    const sub =
      args[0] === 'compose' && args[1] === '--project-name'
        ? args.slice(args.lastIndexOf('-f') + 2)
        : args
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (sub[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
    if (sub[0] === 'compose' && sub[1] === 'version') return ok('v2.29.1\n')
    if (sub[0] === 'ps' && sub[1] === '-q') return ok('kovoid\n')
    if (sub[0] === 'inspect')
      return labels ? ok(JSON.stringify(labels)) : { code: 1, stdout: '', stderr: 'no such object' }
    if (sub[0] === 'image') return ok('sha256:present\n')
    return ok()
  }
  return { runner, calls }
}

function context(
  source: unknown,
  docker: ReturnType<typeof fakeDocker>,
  env: Record<string, string> = {},
) {
  let stdout = ''
  const ctx = util.createContext({
    env,
    homedir: join(tmpdir(), 'kovo-server-pin-nonexistent-home'),
    runner: docker.runner,
    readTextFile: (path: string) => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
    stdout: (s: string) => {
      stdout += s
    },
    stderr: () => {},
  })
  return { ctx: { ...ctx, installSource: () => source }, output: () => stdout }
}

async function up(
  t: { after: (fn: () => void) => void },
  source: unknown,
  labels: Record<string, string> | null,
  env = {},
) {
  const home = tempHome(t)
  const docker = fakeDocker(labels)
  const { ctx, output } = context(source, docker, env)
  const code = await stack.cmdUp(ctx, { dir: home, json: true, wait: false })
  return { code, out: JSON.parse(output()), home, ctx, calls: docker.calls }
}

test('release pin: npm/release installs and pre-pin install.json files keep v<CLI version>', () => {
  const release = { kind: 'release', tag: version.DEFAULT_IMAGE_TAG }
  assert.deepEqual(version.serverPin({ kind: 'package' }), release)
  assert.deepEqual(version.serverPin(install({ ref: 'main', commit: CLI_COMMIT })), release)
  assert.deepEqual(version.serverPin(install({ ref: 'main', commit: '' })), release)
  assert.deepEqual(version.parseInstallMetadata({ json: null, ref: null }), { kind: 'package' })
})

test('exact and nearest_image pins parse as a discriminated union', () => {
  assert.deepEqual(version.serverPin(EXACT), {
    kind: 'exact',
    tag: 'sha-aaaaaaa',
    commit: CLI_COMMIT,
  })
  assert.deepEqual(version.serverPin(NEAREST), {
    kind: 'nearest_image',
    tag: 'sha-bbbbbbb',
    imageCommit: IMAGE_COMMIT,
    cliCommit: CLI_COMMIT,
  })
})

test('a malformed install.json is refused with a clear error, never treated as a release install', () => {
  const malformed = [
    '{not json',
    '[]',
    JSON.stringify({ ref: 'main; rm -rf', commit: CLI_COMMIT }),
    JSON.stringify({ ref: 'main', commit: 'abc' }),
    JSON.stringify({ ref: 'main', commit: CLI_COMMIT, server: 'sha-aaaaaaa' }),
    JSON.stringify({
      ref: 'main',
      commit: CLI_COMMIT,
      server: { kind: 'latest', imageTag: 'sha-aaaaaaa' },
    }),
    JSON.stringify({
      ref: 'main',
      commit: CLI_COMMIT,
      server: { kind: 'exact', imageTag: 'sha-ccccccc' },
    }),
    JSON.stringify({ ref: 'main', commit: '', server: { kind: 'exact', imageTag: 'sha-aaaaaaa' } }),
    JSON.stringify({
      ref: 'main',
      commit: CLI_COMMIT,
      server: { kind: 'nearest_image', imageTag: 'sha-bbbbbbb' },
    }),
    JSON.stringify({
      ref: 'main',
      commit: CLI_COMMIT,
      server: { kind: 'nearest_image', imageTag: 'sha-aaaaaaa', imageCommit: IMAGE_COMMIT },
    }),
  ]
  for (const json of malformed) {
    assert.throws(
      () => version.parseInstallMetadata({ json, ref: null }),
      (error: any) =>
        error instanceof util.CliError && /install record .* is malformed/.test(error.message),
      json,
    )
  }
})

test('exact pin: kovo up runs sha-<7 hex> and accepts a server whose revision is the CLI commit', async t => {
  const r = await up(t, EXACT, { [REVISION]: CLI_COMMIT, [VERSION]: 'sha-aaaaaaa' })
  assert.equal(r.code, 0)
  assert.equal(r.out.tag, 'sha-aaaaaaa')
  assert.equal(r.out.kovoImage, 'ghcr.io/kovo-sh/kovo:sha-aaaaaaa')
  assert.equal(r.out.workerImage, 'ghcr.io/kovo-sh/kovo-worker:sha-aaaaaaa')
  assert.deepEqual(r.out.warnings, [])
  assert.deepEqual(r.out.server.pinned, { kind: 'exact', tag: 'sha-aaaaaaa', commit: CLI_COMMIT })
  const recorded = serverPin.serverStatus(r.ctx, r.home)
  assert.equal(
    recorded.running.revision,
    CLI_COMMIT,
    'kovo status --json reports the verified pair',
  )
  const inspect = r.calls.find(c => c.args[0] === 'inspect')
  assert.deepEqual(inspect?.args, ['inspect', '--format', '{{json .Config.Labels}}', 'kovoid'])
})

test('mismatch: kovo up --json stops with one kovo.agent/v1 error naming both versions and the fix', async t => {
  const r = await up(t, EXACT, { [REVISION]: OTHER_COMMIT, [VERSION]: 'v0.0.6' })
  assert.equal(r.code, 1)
  assert.equal(r.out.schemaVersion, 'kovo.agent/v1')
  assert.equal(r.out.command, 'up')
  assert.equal(r.out.status, 'error')
  assert.equal(r.out.exitCode, 1)
  assert.match(
    r.out.data.message,
    new RegExp(`running Kovo server is v0\\.0\\.6, commit ${OTHER_COMMIT}`),
  )
  assert.match(
    r.out.data.message,
    new RegExp(`pins ghcr\\.io/kovo-sh/kovo:sha-aaaaaaa \\(commit ${CLI_COMMIT}\\)`),
  )
  assert.deepEqual(r.out.remediation, [
    {
      code: 'server_image_mismatch',
      message: 'Run the server image this CLI pins',
      command: `kovo up --dir ${r.home} --pull --json`,
    },
  ])
  assert.equal(
    serverPin.serverStatus(r.ctx, r.home).running,
    null,
    'a refused server is never recorded as verified',
  )
})

test('mismatch caused by a stale KOVO_IMAGE override names the override', async t => {
  const r = await up(t, EXACT, { [VERSION]: 'dev' }, { KOVO_IMAGE: 'kovo:local' })
  assert.equal(r.code, 1)
  assert.match(r.out.data.message, /KOVO_IMAGE=kovo:local overrides the pin: drop it/)
})

test('a server without readable labels is a mismatch (fail closed)', async t => {
  const unlabeled = await up(t, EXACT, {})
  assert.equal(unlabeled.code, 1)
  assert.match(
    unlabeled.out.data.message,
    /running Kovo server is an image without Kovo version labels/,
  )
  const uninspectable = await up(t, EXACT, null)
  assert.equal(uninspectable.code, 1)
  assert.deepEqual(uninspectable.out.data.server.running, {
    kind: 'unreadable',
    reason: 'docker inspect exited 1',
  })
})

test('nearest_image pin: matches the ancestor image commit and keeps the warning', async t => {
  const r = await up(t, NEAREST, { [REVISION]: IMAGE_COMMIT, [VERSION]: 'sha-bbbbbbb' })
  assert.equal(r.code, 0)
  assert.equal(r.out.tag, 'sha-bbbbbbb')
  assert.equal(r.out.warnings.length, 1)
  assert.match(
    r.out.warnings[0],
    /no published server image; Kovo runs ghcr\.io\/kovo-sh\/kovo:sha-bbbbbbb/,
  )
  const own = await up(t, NEAREST, { [REVISION]: CLI_COMMIT })
  assert.equal(own.code, 1, 'the pin is the image commit, not the CLI commit')
})

test('release pin: the server version label must be v<CLI version>', async t => {
  const ok = await up(
    t,
    { kind: 'package' },
    { [VERSION]: version.DEFAULT_IMAGE_TAG, [REVISION]: OTHER_COMMIT },
  )
  assert.equal(ok.code, 0)
  assert.equal(ok.out.tag, version.DEFAULT_IMAGE_TAG)
  const stale = await up(t, { kind: 'package' }, { [VERSION]: 'v0.0.1', [REVISION]: OTHER_COMMIT })
  assert.equal(stale.code, 1)
  assert.match(stale.out.data.message, /running Kovo server is v0\.0\.1/)
})

test('kovo upgrade on a git install refuses and points at the installer, pulling nothing', async t => {
  const home = tempHome(t)
  stack.materializeStack(home)
  const docker = fakeDocker({ [REVISION]: CLI_COMMIT })
  const { ctx, output } = context(EXACT, docker)
  const code = await stack.cmdUpgrade(ctx, { dir: home, json: true })
  assert.equal(code, 1)
  const out = JSON.parse(output())
  assert.equal(out.command, 'upgrade')
  assert.equal(out.status, 'error')
  assert.match(
    out.data.message,
    /installed from git and pins the server ghcr\.io\/kovo-sh\/kovo:sha-aaaaaaa/,
  )
  assert.match(
    out.remediation[0].message,
    /re-run the installer from https:\/\/kovo\.sh\/llms-install\.md/,
  )
  assert.deepEqual(docker.calls, [], 'never pulls or restarts a different server alone')
})
