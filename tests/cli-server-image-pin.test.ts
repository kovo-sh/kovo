// The CLI runs the server image its install pins (install.json `server`, else the release of its own version) and
// refuses a running server that is not that image. Docker is a fake runner; no real engine, network or home dir.
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { parseAgentEnvelope } from '../src/shared/agent-contract/envelope.ts'
import { releasedPackage } from './helpers/released-package.ts'

const PKG_DIR = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const version = await load('src/version.mjs')
const stack = await load('src/stack.mjs')
const { cmdUp } = await load('src/stack-up.mjs')
const { cmdUpgrade } = await load('src/stack-upgrade.mjs')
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
  start = cmdUp,
) {
  const home = tempHome(t)
  const docker = fakeDocker(labels)
  const { ctx, output } = context(source, docker, env)
  const code = await start(ctx, { dir: home, json: true, wait: false })
  return {
    code,
    out: parseAgentEnvelope(JSON.parse(output())) as any,
    home,
    ctx,
    calls: docker.calls,
  }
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
  assert.equal(r.out.data.tag, 'sha-aaaaaaa')
  assert.equal(r.out.data.kovoImage, 'ghcr.io/kovo-sh/kovo:sha-aaaaaaa')
  assert.equal(r.out.data.workerImage, 'ghcr.io/kovo-sh/kovo-worker:sha-aaaaaaa')
  assert.deepEqual(r.out.data.warnings, [])
  assert.deepEqual(r.out.data.server.pinned, {
    kind: 'exact',
    tag: 'sha-aaaaaaa',
    commit: CLI_COMMIT,
  })
  const recorded = serverPin.serverStatus(r.ctx, r.home)
  assert.equal(
    recorded.running.revision,
    CLI_COMMIT,
    'kovo status --json reports the verified pair',
  )
  assert.equal(r.out.schemaVersion, 'kovo.agent/v1', 'kovo up --json success is one agent envelope')
  assert.equal(r.out.status, 'ok')
  const inspects = r.calls
    .filter(c => c.args[0] === 'inspect' && c.args.includes('{{json .Config.Labels}}'))
    .map(c => c.args)
  assert.deepEqual(inspects, [
    [
      'inspect',
      '--format',
      '{{json .Config.Labels}}',
      '--type',
      'image',
      'ghcr.io/kovo-sh/kovo:sha-aaaaaaa',
    ],
    ['inspect', '--format', '{{json .Config.Labels}}', '--type', 'container', 'kovoid'],
  ])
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
    new RegExp(
      `not started: the server image \\S+:sha-aaaaaaa is v0\\.0\\.6, commit ${OTHER_COMMIT}`,
    ),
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
    /server image \S+ is an image without Kovo version labels/,
  )
  const uninspectable = await up(t, EXACT, null)
  assert.equal(uninspectable.code, 1)
  assert.deepEqual(uninspectable.out.data.server.running, {
    kind: 'unreadable',
    reason: 'docker inspect image exited 1',
  })
})

test('nearest_image pin: matches the ancestor image commit and keeps the warning', async t => {
  const r = await up(t, NEAREST, { [REVISION]: IMAGE_COMMIT, [VERSION]: 'sha-bbbbbbb' })
  assert.equal(r.code, 0)
  assert.equal(r.out.data.tag, 'sha-bbbbbbb')
  assert.equal(r.out.data.warnings.length, 1)
  assert.deepEqual(r.out.warnings, r.out.data.warnings)
  assert.equal(r.out.warnings[0].code, 'server_image_nearest')
  assert.match(
    r.out.warnings[0].message,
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
  assert.equal(ok.out.data.tag, version.DEFAULT_IMAGE_TAG)
  const stale = await up(t, { kind: 'package' }, { [VERSION]: 'v0.0.1', [REVISION]: OTHER_COMMIT })
  assert.equal(stale.code, 1)
  assert.match(stale.out.data.message, /server image \S+ is v0\.0\.1/)
})

test('kovo upgrade on a git install refuses and points at the installer, pulling nothing', async t => {
  const home = tempHome(t)
  stack.materializeStack(home)
  const docker = fakeDocker({ [REVISION]: CLI_COMMIT })
  const { ctx, output } = context(EXACT, docker, { KOVO_OFFLINE: '1' })
  const code = await cmdUpgrade(ctx, { dir: home, json: true })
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
    /re-run the installer this Kovo came from .*KOVO_INSTALL_REF=agent\/branch/,
  )
  assert.deepEqual(docker.calls, [], 'never pulls or restarts a different server alone')
})

test('kovo upgrade after an installer run for a newer commit names the command that moves the server', async t => {
  const { home } = await up(t, EXACT, { [REVISION]: CLI_COMMIT })
  // One commit asks nobody for a newer one, and an install of a branch would ask GitHub.
  const newer = (ref: string) =>
    install({
      ref,
      commit: OTHER_COMMIT,
      server: { kind: 'exact', imageTag: `sha-${OTHER_COMMIT}` },
    })
  const docker = fakeDocker(null)
  const upgrade = async (ref: string, flags = {}) => {
    const { ctx, output } = context(newer(ref), docker, { KOVO_OFFLINE: '1' })
    const code = await cmdUpgrade(ctx, { dir: home, json: true, ...flags })
    return { code, out: parseAgentEnvelope(JSON.parse(output())) as any }
  }
  for (const ref of [OTHER_COMMIT, 'main']) {
    const { code, out } = await upgrade(ref)
    assert.deepEqual([code, out.status], [1, 'error'])
    assert.match(out.data.message, new RegExp(`server is .*${CLI_COMMIT}.*pins .*${OTHER_COMMIT}`))
    assert.equal(out.remediation[0].command, `kovo up --dir ${home} --pull --json`)
  }
  const { ctx } = context(newer(OTHER_COMMIT), docker)
  await assert.rejects(cmdUpgrade(ctx, { dir: home }), /Run `kovo up .*--pull --json`/)
  assert.deepEqual(docker.calls, [])

  const moved = context(newer(OTHER_COMMIT), fakeDocker({ [REVISION]: OTHER_COMMIT }))
  assert.equal(await cmdUp(moved.ctx, { dir: home, json: true, wait: false }), 0)
  const { code, out } = await upgrade(OTHER_COMMIT)
  assert.equal(code, 0)
  assert.match(out.data.message, /^Nothing to upgrade/)
})

test('a refused image is never started: no compose up, no pin file, the last verified pair stays in status', async t => {
  const good = await up(t, EXACT, { [REVISION]: CLI_COMMIT, [VERSION]: 'sha-aaaaaaa' })
  assert.equal(good.code, 0)
  const verified = serverPin.serverStatus(good.ctx, good.home).running
  const pinFile = join(good.home, 'compose.kovo-cli.yml')
  const before = readFileSync(pinFile, 'utf8')

  const docker = fakeDocker({ [REVISION]: OTHER_COMMIT, [VERSION]: 'v0.0.6' })
  const { ctx, output } = context(EXACT, docker)
  const code = await cmdUp(ctx, { dir: good.home, json: true, wait: false, tag: 'v0.0.6' })
  assert.equal(code, 1)
  const out = JSON.parse(output())
  assert.equal(out.schemaVersion, 'kovo.agent/v1')
  assert.match(
    out.data.message,
    /^Kovo was not started: the server image ghcr\.io\/kovo-sh\/kovo:v0\.0\.6 is v0\.0\.6/,
  )
  assert.match(out.data.message, /--tag v0\.0\.6 overrides the pin/)
  assert.deepEqual(out.data.server.checked, { kind: 'image', image: 'ghcr.io/kovo-sh/kovo:v0.0.6' })
  const composeUp = docker.calls.filter(c => c.args[0] === 'compose' && c.args.includes('up'))
  assert.deepEqual(composeUp, [], 'the refused image never reaches docker compose up')
  assert.equal(readFileSync(pinFile, 'utf8'), before, 'the stack files keep the verified image')
  assert.deepEqual(
    serverPin.serverStatus(ctx, good.home).running,
    verified,
    'status still reports the running server',
  )
})

test('release pin: a final release promoted by digest from its prerelease keeps the rc label and is accepted', async t => {
  assert.equal(serverPin.releaseVersionMatches('v0.0.6', 'v0.0.6'), true)
  assert.equal(serverPin.releaseVersionMatches('v0.0.6', 'v0.0.6-rc.1'), true)
  assert.equal(serverPin.releaseVersionMatches('v0.0.6', 'v0.0.6-beta-2.1'), true)
  for (const label of [
    null,
    'v0.0.5',
    'v0.0.5-rc.1',
    'v0.0.60',
    'v0.0.6.1',
    'v0.0.6-',
    'v0.0.6-rc..1',
    'v0.0.6+build',
    'dev',
  ]) {
    assert.equal(serverPin.releaseVersionMatches('v0.0.6', label), false, String(label))
  }
  assert.equal(
    serverPin.releaseVersionMatches('v0.0.6-rc.2', 'v0.0.6-rc.1'),
    false,
    'a prerelease pin needs its own label',
  )
  assert.equal(serverPin.releaseVersionMatches('v0.0.6-rc.1', 'v0.0.6-rc.1'), true)

  const promoted = await up(
    t,
    { kind: 'package' },
    { [VERSION]: `${version.DEFAULT_IMAGE_TAG}-rc.1`, [REVISION]: OTHER_COMMIT },
  )
  assert.equal(promoted.code, 0)
  assert.equal(promoted.out.status, 'ok')
  const unrelated = await up(
    t,
    { kind: 'package' },
    { [VERSION]: 'v0.0.1-rc.1', [REVISION]: OTHER_COMMIT },
  )
  assert.equal(unrelated.code, 1)
})

test('a package with its commit accepts a preview label only on the build it was promoted from', async t => {
  const final = releasedPackage(t, { version: '0.0.7', releaseCommit: CLI_COMMIT })
  const { checkServer } = await final.load('packages/cli/src/server-pin.mjs')
  const verdict = (tag: string, label: string, revision: string | null) =>
    checkServer({ kind: 'release', tag }, { kind: 'labeled', version: label, revision }).kind
  assert.equal(verdict('v0.0.7', 'v0.0.7-rc.4', CLI_COMMIT), 'match')
  assert.equal(verdict('v0.0.7', 'v0.0.7-rc.4', OTHER_COMMIT), 'mismatch')
  assert.equal(verdict('v0.0.7', 'v0.0.7-rc.4', null), 'mismatch')
  assert.equal(verdict('v0.0.7', 'v0.0.7', OTHER_COMMIT), 'match', 'its own label is enough')
  assert.equal(verdict('v0.0.7', 'v0.0.8-rc.1', CLI_COMMIT), 'mismatch')
  // The way back asks about the server of an earlier final version, whose commit this package does not know.
  assert.equal(verdict('v0.0.6', 'v0.0.6-rc.2', OTHER_COMMIT), 'match')

  // The pulled image of the final tag has the label of the preview.
  const { cmdUp: upFinal } = await final.load('packages/cli/src/stack-up.mjs')
  const image = (revision: string) => ({ [VERSION]: 'v0.0.7-rc.4', [REVISION]: revision })
  const promoted = await up(t, { kind: 'package' }, image(CLI_COMMIT), {}, upFinal)
  assert.deepEqual([promoted.code, promoted.out.data.tag], [0, 'v0.0.7'])
  const wrong = await up(t, { kind: 'package' }, image(OTHER_COMMIT), {}, upFinal)
  assert.equal(wrong.code, 1)
  assert.match(wrong.out.data.message, /^Kovo was not started: the server image \S+:v0\.0\.7 is v0/)
  assert.ok(!wrong.calls.some(c => c.args[0] === 'compose' && c.args.includes('up')))

  // From one preview to the next, as before: only its own label.
  const preview = releasedPackage(t, { version: '0.0.7-rc.4', releaseCommit: CLI_COMMIT })
  const next = await preview.load('packages/cli/src/server-pin.mjs')
  const pin = { kind: 'release', tag: 'v0.0.7-rc.4' }
  const labeled = (label: string) => ({ kind: 'labeled', version: label, revision: CLI_COMMIT })
  assert.equal(next.checkServer(pin, labeled('v0.0.7-rc.4')).kind, 'match')
  assert.equal(next.checkServer(pin, labeled('v0.0.7-rc.3')).kind, 'mismatch')
})
