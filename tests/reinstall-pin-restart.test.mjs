/**
 * The first setup or lab boot after a reinstall runs the server image the new CLI pins (hermetic: the real CLI and the
 * real stack start on a fake Docker runner, a faked /health and temp homes):
 *   - a tag or server an older CLI saved never wins over the pin, and is never called an override;
 *   - an explicit `--tag` still wins;
 *   - setup and `kovo lab boot` move a healthy server that is not the pin before they use it, once;
 *   - setup also moves one that an older CLI started in vain on the database of a newer server;
 *   - when the pinned image is refused, `remediation[].command` carries the command that fixes it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { labBootFixes } from '../packages/cli/src/setup-job-report.mjs'
import {
  restartServer,
  readState,
  resolveStackConfig,
  startStack,
  writeState,
} from '../packages/cli/src/stack.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
import {
  DEFAULT_IMAGE_TAG,
  DEFAULT_KOVO_IMAGE,
  KOVO_IMAGE_REPOSITORY,
} from '../packages/cli/src/version.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const OLD_TAG = 'sha-a7af711'
const OLD_REVISION = 'a7af711'.padEnd(40, '0')
const VERSION_LABEL = 'org.opencontainers.image.version'
const REVISION_LABEL = 'org.opencontainers.image.revision'
const labFileMissing = async () => ({ kind: 'lab_file_missing', path: '.kovo/lab.compose.yml' })

/** Setup got as far as writing the lab file with an older CLI, whose server still runs; then the CLI was reinstalled. */
async function reinstalled(t) {
  const h = harness(t)
  const labThatBoots = h.setup.labBoot
  h.setup.labBoot = labFileMissing
  const first = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(first.envelope.status, 'lab_file_needed', first.stdout)
  const pinned = { kind: 'exact', tag: OLD_TAG, commit: OLD_REVISION }
  const running = { kind: 'labeled', version: null, revision: OLD_REVISION }
  const old = { tag: OLD_TAG, server: { pinned, running } }
  writeState(h.home, old)

  const docker = {
    image: `${KOVO_IMAGE_REPOSITORY}:${OLD_TAG}`,
    ups: 0,
    mislabeled: false,
    oldFails: false,
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  const labels = image => {
    const isPin = image === DEFAULT_KOVO_IMAGE && !docker.mislabeled
    return JSON.stringify(
      isPin ? { [VERSION_LABEL]: DEFAULT_IMAGE_TAG } : { [REVISION_LABEL]: OLD_REVISION },
    )
  }
  const runner = async (_command, args, options) => {
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
    if (args[0] === 'compose') {
      if (args.includes('version')) return ok('v2.29.1\n')
      if (args.includes('ps')) return ok('kovoid\n')
      if (args.includes('up')) {
        docker.ups++
        docker.image = options.env.KOVO_IMAGE
      }
      return ok()
    }
    if (args[0] === 'inspect')
      return ok(labels(args.at(-1) === 'kovoid' ? docker.image : args.at(-1)))
    return ok()
  }
  const host = {
    runner,
    request: async () => {
      if (docker.oldFails && docker.image !== DEFAULT_KOVO_IMAGE)
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      return { status: 200, headers: {}, text: 'ok' }
    },
    readTextFile: path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
  }
  // The real stack start and lab consent restart run on the fake Docker.
  const withEngine = ctx => ({ ...ctx, stackRuntime: h.readyRuntime })
  const setup = {
    startStack: undefined,
    restartServer: (ctx, home) => restartServer(withEngine(ctx), home),
    loadImages: async () => {},
  }
  const cli = (args, more = {}) => h.cli(args, { ...host, setup: { ...setup, ...more } })
  const ctx = withEngine({
    ...createContext({ ...host, env: {}, homedir: h.home, platform: 'linux' }),
    request: host.request,
  })
  return { ...h, docker, cli, ctx, old, labThatBoots }
}

test("setup's start step moves a healthy server an older CLI started, before the lab boot and only once", async t => {
  const r = await reinstalled(t)
  let imageAtBoot = null
  const labBoot = async () => {
    imageAtBoot = r.docker.image
    return labFileMissing()
  }
  const moved = await r.cli(['setup', '--json'], { labBoot })
  assert.equal(moved.envelope.status, 'lab_file_needed', moved.stdout)
  assert.equal(imageAtBoot, DEFAULT_KOVO_IMAGE)
  assert.equal(readState(r.home).tag, DEFAULT_IMAGE_TAG)
  assert.equal(readState(r.home).server.running.version, DEFAULT_IMAGE_TAG)
  assert.equal(r.docker.ups, 1)

  await r.cli(['setup', '--json'], { labBoot })
  assert.equal(r.docker.ups, 1, 'a server on the pin is left alone')

  // The same once setup is finished: "Kovo is ready" is said of the server this CLI pins.
  const labBooted = { labBoot: r.labThatBoots }
  const finished = await r.cli(['setup', '--json'], labBooted)
  assert.match(finished.envelope.data.message, /^Kovo is ready/, finished.stdout)
  assert.equal(r.docker.ups, 1)
  r.docker.image = `${KOVO_IMAGE_REPOSITORY}:${OLD_TAG}`
  writeState(r.home, r.old)
  const ready = await r.cli(['setup', '--json'], labBooted)
  assert.match(ready.envelope.data.message, /^Kovo is ready/, ready.stdout)
  assert.deepEqual([r.docker.image, r.docker.ups], [DEFAULT_KOVO_IMAGE, 2])
})

test('setup of a newer CLI gets out of a start that an older one tried in vain, on a database that a newer server had changed', async t => {
  const r = await reinstalled(t)
  r.docker.oldFails = true
  const failure = 'Kovo did not become healthy within 180s'
  const startStack = async () => {
    throw new CliError(failure)
  }
  const stuck = await r.cli(['setup', '--json'], { startStack })
  assert.equal(stuck.envelope.status, 'error', stuck.stdout)
  assert.ok(stuck.envelope.data.message.includes(failure), stuck.stdout)
  writeState(r.home, r.old)

  const out = await r.cli(['setup', '--json'], { labBoot: labFileMissing })
  assert.equal(out.envelope.status, 'lab_file_needed', out.stdout)
  assert.deepEqual([r.docker.image, r.docker.ups], [DEFAULT_KOVO_IMAGE, 1])
})

test('a lab boot run first after the reinstall restarts Kovo on the pin, whatever tag was saved', async t => {
  const r = await reinstalled(t)
  let restarted = null
  const labBoot = async () => {
    restarted = r.docker.image
    return labFileMissing()
  }
  const booted = await r.cli(['lab', 'boot', '--json'], { labBoot })
  assert.equal(booted.envelope.status, 'lab_file_needed', booted.stdout)
  assert.equal(restarted, DEFAULT_KOVO_IMAGE)
  assert.equal(r.docker.ups, 1)
  assert.doesNotMatch(booted.stdout, /overrides the pin|--tag/)
})

test('a refused server image names no override, and its fix is the first remediation command', async t => {
  const r = await reinstalled(t)
  r.docker.mislabeled = true
  const refused = await r.cli(['setup', '--json'])
  assert.equal(refused.envelope.status, 'error')
  assert.match(refused.envelope.data.message, /but this CLI pins/)
  assert.doesNotMatch(refused.stdout, /overrides the pin|--tag/)
  assert.equal(refused.envelope.remediation[0].command, 'kovo up --pull --json')

  // The restart a lab boot asks for (its command names the temp home, so it is read before the envelope).
  const restart = await restartServer(r.ctx, r.home)
  assert.equal(restart.kind, 'failed')
  assert.doesNotMatch(restart.reason, /overrides the pin|--tag/)
  assert.deepEqual(
    labBootFixes({ ...restart, kind: 'error' }).map(f => f.command),
    [`kovo up --dir ${r.home} --pull --json`, 'kovo lab boot --json'],
  )
  assert.equal(r.docker.ups, 0, 'the refused image never starts')
})

test('an explicit --tag still wins over the pin and the saved tag', async t => {
  const r = await reinstalled(t)
  assert.equal(resolveStackConfig(r.ctx, r.home, {}, { forUp: true }).tag, DEFAULT_IMAGE_TAG)
  assert.equal(resolveStackConfig(r.ctx, r.home, { tag: 'v9.9.9' }, { forUp: true }).tag, 'v9.9.9')

  const explicit = startStack(r.ctx, { dir: r.home, json: true, tag: OLD_TAG })
  await assert.rejects(explicit, new RegExp(`--tag ${OLD_TAG} overrides the pin`))
})

test('a lab boot that cannot start the engine carries the setup command, not only a retry', async t => {
  const r = await reinstalled(t)
  // No engine is injected: the sandbox was removed, so the restart asks for setup.
  const stopped = await r.cli(['lab', 'boot', '--json'], { restartServer: undefined })
  assert.equal(stopped.envelope.status, 'lab_boot_failed')
  assert.equal(stopped.envelope.remediation[0].command, 'kovo setup --json')
})
