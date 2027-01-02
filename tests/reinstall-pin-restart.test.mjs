/**
 * The first setup or lab boot after a reinstall runs the server image the new CLI pins (hermetic: the real CLI and the
 * real stack start on a fake Docker runner, a faked /health and temp homes):
 *   - a tag or server an older CLI saved never wins over the pin, and is never called an override;
 *   - an explicit `--tag` still wins;
 *   - setup and `kovo lab boot` move a healthy server that is not the pin before they use it, once;
 *   - setup also moves one that an older CLI started in vain on the database of a newer server;
 *   - when the pinned image is refused, `remediation[].command` carries the command that fixes it;
 *   - a final release moves the server of a preview of its version, unless that is the very build it was promoted from;
 *   - a server with a scan at work is not replaced before the scan is over or the user says so, by whatever command.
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
import { cmdUp } from '../packages/cli/src/stack-up.mjs'
import { CliError, createContext } from '../packages/cli/src/util.mjs'
import {
  DEFAULT_IMAGE_TAG,
  DEFAULT_KOVO_IMAGE,
  KOVO_IMAGE_REPOSITORY,
} from '../packages/cli/src/version.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { releasedPackage } from './helpers/released-package.ts'
import { labelsOf, serverWith } from './helpers/silent-kovo.mjs'

const OLD_TAG = 'sha-a7af711'
const OLD_REVISION = 'a7af711'.padEnd(40, '0')
const VERSION_LABEL = 'org.opencontainers.image.version'
const REVISION_LABEL = 'org.opencontainers.image.revision'
const labFileMissing = async () => ({ kind: 'lab_file_missing', path: '.kovo/lab.compose.yml' })

const OLD = {
  tag: OLD_TAG,
  pinned: { kind: 'exact', tag: OLD_TAG, commit: OLD_REVISION },
  labels: { [REVISION_LABEL]: OLD_REVISION },
}
const HERE = {
  kovo: { harness, restartServer },
  pin: { image: DEFAULT_KOVO_IMAGE, labels: { [VERSION_LABEL]: DEFAULT_IMAGE_TAG } },
}

/** The container of the server, as the CLI has Docker print it. */
const serverRow = (home, image, Restarting) => ({
  ...{
    Id: 'kovoid',
    Name: '/kovo-kovo-1',
    Image: image,
    Ref: image,
    Labels: labelsOf(home, 'kovo'),
  },
  ...{
    Created: '',
    StartedAt: '2027-01-01T00:00:00Z',
    Restarts: 0,
    Running: true,
    Restarting,
  },
  ...{ Mounts: [], Networks: {} },
})

/**
 * Setup got as far as writing the lab file with an older CLI, whose server still runs; then the CLI was reinstalled. `kovo`: the new
 * CLI; `pin`: the image it pins.
 */
async function reinstalled(t, before = OLD, { kovo, pin } = HERE) {
  const h = kovo.harness(t)
  const labThatBoots = h.setup.labBoot
  h.setup.labBoot = labFileMissing
  const first = await h.cli(['setup', '--json', '--app-current'])
  assert.equal(first.envelope.status, 'lab_file_needed', first.stdout)
  const running = {
    kind: 'labeled',
    version: before.labels[VERSION_LABEL] ?? null,
    revision: before.labels[REVISION_LABEL],
  }
  const old = { tag: before.tag, server: { pinned: before.pinned, running } }
  writeState(h.home, old)

  const docker = {
    image: `${KOVO_IMAGE_REPOSITORY}:${before.tag}`,
    ups: 0,
    mislabeled: false,
    oldFails: false,
    /** What the server says of its scans. */
    runs: { openRuns: [] },
    /** The settings of the server that runs, as compose writes them on its container. */
    hash: 'older',
  }
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  /** The older server refuses the database and ends, and Docker starts it again and again. */
  const fails = () => docker.oldFails && docker.image !== DEFAULT_KOVO_IMAGE
  const labels = image =>
    JSON.stringify(image === pin.image && !docker.mislabeled ? pin.labels : before.labels)
  const runner = async (_command, args, options) => {
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
    if (args[0] === 'compose') {
      if (args.includes('version')) return ok('v2.29.1\n')
      if (args.includes('ps')) return ok('kovoid\n')
      const next = `${options.env.KOVO_IMAGE} ${options.env.KOVO_PORT}`.replace(' ', '|')
      if (args.includes('--hash')) return ok(`kovo ${next}\n`)
      if (args.includes('up')) {
        docker.ups++
        docker.image = options.env.KOVO_IMAGE
        docker.hash = next
      }
      return ok()
    }
    if (args.some(arg => arg.includes('config-hash')))
      return ok(`true ${docker.hash} ${docker.image}\n`)
    // An image has its name as its id.
    if (args[0] === 'image') return ok(`${args.at(-1)}\n`)
    if (args[0] === 'ps' && args.includes(`label=com.docker.compose.service=kovo`))
      return ok('kovoid\n')
    if (args[0] === 'container' && args.at(-1) === 'kovoid')
      return ok(JSON.stringify(serverRow(h.home, docker.image, fails())))
    if (args.includes('{{json .State}}'))
      return ok(
        JSON.stringify({
          ...{ Running: true, Restarting: fails() },
          StartedAt: '2027-01-01T00:00:00Z',
        }),
      )
    if (args[0] === 'inspect')
      return ok(labels(args.at(-1) === 'kovoid' ? docker.image : args.at(-1)))
    return ok()
  }
  const host = {
    runner,
    request: async url => {
      if (fails()) throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      return serverWith(() => docker.runs)(url)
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
    restartServer: (ctx, home, lines) => kovo.restartServer(withEngine(ctx), home, lines),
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

test('a final release moves the server of an earlier preview, and keeps the one it was promoted from', async t => {
  const [commit, other] = ['a'.repeat(40), 'b'.repeat(40)]
  const { load } = releasedPackage(t, { version: '0.0.7', releaseCommit: commit })
  const kovo = {
    ...(await load('tests/helpers/cli-setup-harness.ts')),
    ...(await load('packages/cli/src/stack.mjs')),
  }
  // The images of the final version are those of its last preview, with the label of that one.
  const image = `${KOVO_IMAGE_REPOSITORY}:v0.0.7`
  const labels = { [VERSION_LABEL]: 'v0.0.7-rc.4', [REVISION_LABEL]: commit }
  const after = (tag, revision) =>
    reinstalled(
      t,
      {
        tag,
        pinned: { kind: 'release', tag },
        labels: { [VERSION_LABEL]: tag, [REVISION_LABEL]: revision },
      },
      { kovo, pin: { image, labels } },
    )

  for (const command of [['setup'], ['lab', 'boot']]) {
    const earlier = await after('v0.0.7-rc.3', other)
    const atBoot = []
    const labBoot = async () => {
      atBoot.push(earlier.docker.image)
      return labFileMissing()
    }
    for (const time of ['first', 'second']) {
      const { envelope, stdout } = await earlier.cli([...command, '--json'], { labBoot })
      assert.equal(envelope.status, 'lab_file_needed', stdout)
      assert.equal(earlier.docker.ups, 1, `${command.join(' ')}, ${time} time`)
    }
    assert.deepEqual(atBoot, [image, image])
    assert.equal(readState(earlier.home).server.running.revision, commit)

    const same = await after('v0.0.7-rc.4', commit)
    const kept = await same.cli([...command, '--json'], { labBoot: labFileMissing })
    assert.equal(kept.envelope.status, 'lab_file_needed', kept.stdout)
    assert.equal(same.docker.ups, 0, `${command.join(' ')} leaves the build of this release alone`)
  }
})

const AT_WORK = { openRuns: [{ id: 'run-7', status: 'running' }] }
const PAUSED = { id: 'run-8', status: 'paused' }
const commandsOf = ({ envelope }) => envelope.remediation.map(fix => fix.command)

/** The server is as it was, and the answer says why and what goes on. */
function assertAsked(r, out, [again, now]) {
  assert.equal(r.docker.ups, 0, out.stdout)
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  const { message } = out.envelope.data
  assert.match(
    message,
    /^Kovo left its server as it is, because a scan is at work on it \(run-7\)\./,
  )
  const wait = 'kovo wait run-7 --json'
  for (const command of [wait, again, now]) assert.ok(message.includes(`\`${command}\``), message)
  assert.deepEqual(commandsOf(out), [wait, again, now])
}

test('setup does not replace an older server with a scan at work, and the same call goes on once the scan is over', async t => {
  const r = await reinstalled(t)
  const setup = (...more) => r.cli(['setup', '--json', ...more], { labBoot: labFileMissing })
  // Of v0.0.6, which does not list its open scans, the newest ones tell.
  for (const runs of [AT_WORK, { recentRuns: AT_WORK.openRuns }]) {
    r.docker.runs = runs
    const asked = await setup()
    assertAsked(r, asked, ['kovo setup --json', 'kovo setup --force --json'])
    assert.equal(asked.envelope.data.complete, false)
  }
  r.docker.runs = { openRuns: [] }
  const over = await setup()
  assert.equal(over.envelope.status, 'lab_file_needed', over.stdout)
  assert.deepEqual([r.docker.image, r.docker.ups], [DEFAULT_KOVO_IMAGE, 1])

  const forced = await reinstalled(t)
  forced.docker.runs = AT_WORK
  const now = await forced.cli(['setup', '--force', '--json'], { labBoot: labFileMissing })
  assert.equal(now.envelope.status, 'lab_file_needed', now.stdout)
  assert.equal(forced.docker.ups, 1)
})

test('setup keeps a scan that only waits and says how to go on with it, also on v0.0.6, which cannot tell', async t => {
  for (const runs of [
    { openRuns: [{ ...PAUSED, sendsRequests: false }] },
    { recentRuns: [PAUSED] },
  ]) {
    const r = await reinstalled(t)
    r.docker.runs = runs
    const out = await r.cli(['setup', '--json'], { labBoot: labFileMissing })
    assert.equal(out.envelope.status, 'lab_file_needed', out.stdout)
    assert.equal(r.docker.ups, 1)
    assert.match(JSON.stringify(out.envelope.warnings), /kovo runs resume run-8/)
  }
})

test('a scan that starts while setup downloads the new server is not cut off either', async t => {
  const r = await reinstalled(t)
  const loadImages = async () => void (r.docker.runs = AT_WORK)
  const out = await r.cli(['setup', '--json'], { loadImages })
  assertAsked(r, out, ['kovo setup --json', 'kovo setup --force --json'])
})

test('a lab boot leaves an older server with a scan at work alone, before it starts or stops anything', async t => {
  const r = await reinstalled(t)
  r.docker.runs = AT_WORK
  const asked = await r.cli(['lab', 'boot', '--json'], { labBoot: () => assert.fail('a lab boot') })
  assertAsked(r, asked, [`kovo lab boot --repo ${r.repo} --json`, 'kovo up --force --json'])
  r.docker.runs = { openRuns: [] }
  const over = await r.cli(['lab', 'boot', '--json'], { labBoot: labFileMissing })
  assert.equal(over.envelope.status, 'lab_file_needed', over.stdout)
  assert.equal(r.docker.ups, 1)
})

test('kovo up asks when it would replace the server, for an update or for other settings, and only then', async t => {
  const r = await reinstalled(t)
  const up = flags => cmdUp(r.ctx, { json: true, dir: r.home, ...flags }, { setup: r.setup })
  const asks = now => error => {
    assert.match(error.message, /a scan is at work on it \(run-7\)/)
    assert.equal(error.status, 'needs_human')
    assert.ok(error.message.includes(now), error.message)
    return true
  }
  r.docker.runs = AT_WORK
  r.ctx.stdout = () => {}
  await assert.rejects(up({}), asks(`kovo up --force --json --dir ${r.home}`))
  assert.equal(r.docker.ups, 0)
  assert.equal(await up({ force: true }), 0)
  assert.equal(r.docker.ups, 1)
  // Compose leaves a server with the same settings as it is.
  assert.equal(await up({}), 0)
  await assert.rejects(up({ port: '8123' }), asks('--port 8123'))
  assert.equal(r.docker.ups, 2)
})
