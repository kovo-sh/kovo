/**
 * A lab on a Docker the user already had, of the age that Debian 13 ships: engine 26.1.5, Compose 2.26.1, buildx 0.13.1. The
 * stand-in engine refuses what those programs refuse, with their own words (recorded from them in a container). And a Docker
 * that is too old for a lab is named, with its version, by `kovo doctor` and by the boot, before anything is made in it.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labBoot, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { startLabBuild } from '../packages/cli/src/lab-build.mjs'
import { FILES_HERE } from '../packages/cli/src/lab-client-files.mjs'
import { copyRepo } from '../packages/cli/src/lab-server-copy.mjs'
import * as tools from '../packages/cli/src/runtime/docker-tools.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { givenInput } from './helpers/given-input.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = stderr => ({ code: 1, stdout: '', stderr })
/** What `docker` answers for a program: its version, or null for one that is not there. */
const answer = said => (said === null ? bad('docker: unknown command\n') : ok(said))
const DEBIAN_13 = {
  compose: '2.26.1-4\n',
  buildx: 'github.com/docker/buildx 0.13.1+ds1 0.13.1+ds1-3\n',
}

/** `docker buildx create` of 0.13.1: the flags and the options of its docker-container driver that it knows. */
const CREATE_FLAGS =
  /^--(name|driver|driver-opt|buildkitd-flags|buildkitd-config|bootstrap|append|leave|node|platform|use)(=|$)/
const DRIVER_OPTIONS =
  /^(network|image|memory|memory-swap|cpu-\w+|cpuset-\w+|cgroup-parent|restart-policy|env\..+)=/
function buildx013Create(args) {
  const flag = args.find(a => a.startsWith('--') && !CREATE_FLAGS.test(a))
  if (flag !== undefined) return bad(`unknown flag: ${flag}\n`)
  const option = args.find(
    (_, i) => args[i - 1] === '--driver-opt' && !DRIVER_OPTIONS.test(args[i]),
  )
  if (option === undefined) return ok()
  const name = option.split('=')[0]
  return bad(
    `ERROR: failed to initialize builder b (b0): invalid driver option ${name} for docker-container driver\n`,
  )
}

/** The engine with the user's own programs, and every docker call it got. */
function olderEngine(
  says = DEBIAN_13,
  compose = async args => assert.fail(`compose ${args.join(' ')}`),
) {
  const calls = []
  const engine = withEgressFakes(
    {
      kovoProject: 'kovo',
      docker: async args => assert.fail(`docker ${args.join(' ')}`),
      compose,
    },
    { calls, buildxVersion: answer(says.buildx), composeVersion: answer(says.compose) },
  )
  const docker = async (args, options) => {
    const res = await engine.docker(args, options)
    return args[0] === 'buildx' && args[1] === 'create' ? buildx013Create(args) : res
  }
  return { calls, engine: { ...engine, docker } }
}

const startBuild = engine =>
  startLabBuild({ now: () => 0, sleep: async () => {}, platform: 'linux' }, engine, {
    composeVersion: DEBIAN_13.compose,
    project: 'kovo-lab-app-b1',
    externalServices: [],
    reach: { kind: 'locked', hosts: [] },
    fakedHosts: [],
    net: { subnet: '10.9.9.0/24', ipRange: '10.9.9.0/25', gateway: '10.9.9.1', gate: '10.9.9.254' },
    deadline: 0,
    files: FILES_HERE,
  })

function tempRepo(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-older-docker-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, 'main.js'), 'console.log(1)\n')
  return { root, repo }
}

test('a buildx that does not know `default-load` still gets the lab builder', async () => {
  const started = await startBuild(olderEngine().engine)
  assert.equal(started.kind, 'started', JSON.stringify(started))
})

test("the app's code is copied although the computer has no user with the server's id", async t => {
  const { repo } = tempRepo(t)
  let tar = null
  const engine = {
    docker: async (args, options) => {
      if (args[0] !== 'cp') return ok(args.includes('id') ? '10001\n' : '')
      if (args.includes('-a') || args.includes('--archive'))
        return bad(
          'Error response from daemon: getent unable to find entry "10001:10001" in passwd database\n',
        )
      tar = givenInput(options)
      return ok()
    },
  }
  const ctx = { runner: async () => bad('not a git repository') }
  const copied = await copyRepo(ctx, engine, 'kovo1', repo, 'p1')
  assert.deepEqual(copied, { kind: 'copied', files: 1 })
  // Docker keeps the owner that the tar gives: every entry of it has the server's ids (octal, at 108 and 116 of a header).
  const headers = []
  for (let at = 0; tar[at] !== 0;) {
    headers.push(tar.subarray(at, at + 512))
    const size = Number.parseInt(tar.toString('latin1', at + 124, at + 136), 8)
    at += 512 + Math.ceil(size / 512) * 512
  }
  assert.ok(headers.length > 0)
  for (const header of headers)
    for (const field of [108, 116])
      assert.equal(Number.parseInt(header.toString('latin1', field, field + 8), 8), 10001)
})

test('the versions a lab works with, and those it does not', () => {
  const buildx = (version, compose) =>
    tools.checkBuildx(`github.com/docker/buildx v${version} 7884339\n`, `${compose}\n`)
  assert.equal(tools.checkBuildx(DEBIAN_13.buildx, DEBIAN_13.compose).kind, 'fits')
  assert.equal(tools.checkCompose(DEBIAN_13.compose).kind, 'fits')
  assert.equal(buildx('0.13.0', '2.40.0').kind, 'fits')
  assert.equal(buildx('0.12.1', '2.26.1').kind, 'too_old')
  assert.equal(buildx('0.17.0', '5.8.1').kind, 'fits')
  assert.equal(tools.checkCompose('v2.24.4\n').kind, 'fits')
  assert.equal(tools.checkCompose('2.24.3\n').kind, 'too_old')
  // Kovo's own Compose, for a Docker that has none, beside the user's older buildx.
  const mixed = buildx('0.13.1', '5.8.1')
  assert.equal(mixed.kind, 'too_old')
  assert.match(
    mixed.reason,
    /buildx 0\.13\.1, but Docker Compose 5\.8\.1 .* buildx 0\.17\.0 or newer/,
  )
  // Somebody's own build names no version: nothing says that it is too old.
  assert.equal(tools.checkBuildx('github.com/docker/buildx (devel)\n', 'dev\n').kind, 'fits')
})

test('a buildx that is too old is named before anything is made in the Docker', async () => {
  const { calls, engine } = olderEngine({
    ...DEBIAN_13,
    buildx: 'github.com/docker/buildx v0.12.1 30feaa1\n',
  })
  const failed = await startBuild(engine)
  assert.equal(failed.kind, 'failed')
  assert.equal(failed.fixBy, 'this_computer')
  assert.match(failed.reason, /has buildx 0\.12\.1, and Kovo needs 0\.13\.0 or newer/)
  assert.match(failed.reason, /kovo setup --runtime vm --json/)
  assert.deepEqual(
    calls.map(c => c.join(' ')),
    ['buildx version'],
  )
})

/** `kovo lab boot` of a lab with one image build, on a Docker with these programs. */
async function boot(t, says, platform = 'linux') {
  const { root, repo } = tempRepo(t)
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  const project = labProjectName(repo)
  const web = { build: { context: repo }, expose: ['3000'], networks: { default: null } }
  const networks = { default: { name: `${project}_default` } }
  const { calls, engine } = olderEngine(says, async args => {
    if (args.includes('config'))
      return ok(JSON.stringify({ name: project, services: { web }, networks }))
    return assert.fail(`compose ${args.join(' ')}`)
  })
  const result = await labBoot(
    {
      ...{ cwd: repo, now: () => 0, sleep: async () => {}, platform, env: {} },
      runner: async () => assert.fail('a plain folder never runs git'),
    },
    {
      ...{
        repo,
        composeFile: LAB_COMPOSE_FILE,
        service: null,
        port: null,
        home: join(root, 'home'),
        engine,
      },
      ...{ knownProjectId: null, learnBuildHosts: false, force: false },
      labSource: async () => ({ kind: 'host', path: repo }),
      rpc: async name => assert.fail(name),
      enableLocalLab: async () => assert.fail('not reached'),
      fetch: async () => assert.fail('no network'),
      onProgress: () => {},
    },
  )
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.ok(!calls.some(c => c[1] === 'create'), JSON.stringify(calls))
  return result
}

test('a boot stops at a Compose that would leave an app its own name server', async t => {
  const result = await boot(t, { ...DEBIAN_13, compose: '2.23.3\n' })
  assert.deepEqual([result.stage, result.fixBy], ['validate', 'this_computer'])
  assert.match(result.hint, /Docker Compose 2\.23\.3, and Kovo needs 2\.24\.4 or newer/)
})

test('a boot names the buildx that the Compose of this Docker refuses', async t => {
  const result = await boot(t, { ...DEBIAN_13, compose: '5.8.1\n' })
  assert.deepEqual([result.stage, result.fixBy], ['build', 'this_computer'])
  assert.match(result.hint, /buildx 0\.13\.1, but Docker Compose 5\.8\.1 .* 0\.17\.0 or newer/)
})

/** What `kovo doctor` prints with the user's own programs. */
async function doctor(t, says, args = [], platform = 'linux') {
  const { stdout } = await harness(t, platform).cli(['doctor', ...args], {
    latestRelease: async () => null,
    runner: async (_cmd, args) => {
      const line = args.join(' ')
      if (line.includes('compose') && line.includes('version')) return answer(says.compose)
      if (line.includes('buildx version')) return answer(says.buildx)
      return line.startsWith('info') ? ok('26.1.5\n') : bad('not asked in this test')
    },
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
  })
  return stdout
}

/** Its rows, by their id. */
async function doctorRows(t, says) {
  const rows = JSON.parse(await doctor(t, says, ['--json'])).data.checks
  return Object.fromEntries(rows.map(row => [row.id, row]))
}

test('the doctor takes the programs of Debian 13, and names the one that is too old', async t => {
  const fits = await doctorRows(t, DEBIAN_13)
  assert.deepEqual([fits.compose.status, fits.buildx.status], ['PASS', 'PASS'])
  const old = await doctorRows(t, {
    compose: '2.23.3\n',
    buildx: 'github.com/docker/buildx v0.12.1 30feaa1\n',
  })
  assert.deepEqual([old.compose.status, old.buildx.status], ['FAIL', 'FAIL'])
  assert.match(old.compose.detail, /2\.23\.3, and Kovo needs 2\.24\.4/)
  assert.match(old.buildx.detail, /0\.12\.1, and Kovo needs 0\.13\.0/)
  for (const row of [old.compose, old.buildx])
    assert.match(row.hint, /kovo setup --runtime vm --json/)
})

const TOO_OLD = { compose: '2.23.3\n', buildx: 'github.com/docker/buildx v0.12.1 30feaa1\n' }

/** Kovo's own command line takes every `kovo` command that `hint` names: exit code 8 is a command it does not have here. */
async function takesCommandsOf(t, hint, platform) {
  const commands = [...hint.matchAll(/`kovo ([^`]+)`/g)].map(found => found[1])
  for (const command of commands) {
    const h = harness(t, platform)
    const seams = {
      runner: async () => bad('not asked in this test'),
      request: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
    }
    // The hints are for a Kovo that is set up: `kovo lab boot` boots the app that setup knows.
    const ready = await h.cli(['setup', '--app-current', '--json'], seams)
    assert.equal(ready.code, 0, ready.stdout)
    const { code, stdout, stderr } = await h.cli(command.split(' '), seams)
    assert.notEqual(code, 8, `${platform}: kovo ${command}: ${stdout}${stderr}`)
  }
  return commands
}

/** The hints for a Compose and a buildx that are too old name these commands, and say this. */
const FIXES = {
  linux: {
    command: 'setup --runtime vm --json',
    says: /Update (Compose|buildx), or use Kovo's own/,
  },
  darwin: { command: 'setup --json', says: /Kovo then uses its own (Compose|buildx)/ },
  win32: { command: null, says: /Update Docker Desktop, which brings Compose and buildx\./ },
}

for (const [platform, { command, says }] of Object.entries(FIXES)) {
  test(`on ${platform} the hints for older programs name only commands that work there`, async t => {
    const named = command === null ? [] : [command]
    for (const plugin of ['Compose', 'buildx']) {
      const hint = tools.updateDockerTool(plugin, platform)
      assert.deepEqual(await takesCommandsOf(t, hint, platform), named)
      assert.match(hint, says)
    }
    const boots = [
      await boot(t, { ...DEBIAN_13, compose: TOO_OLD.compose }, platform),
      await boot(t, { ...DEBIAN_13, buildx: TOO_OLD.buildx }, platform),
    ]
    for (const { hint } of boots) {
      assert.deepEqual(await takesCommandsOf(t, hint, platform), [...named, 'lab boot --json'])
      assert.match(hint, says)
    }
    const without = await boot(t, { ...DEBIAN_13, buildx: null }, platform)
    assert.ok((await takesCommandsOf(t, without.hint, platform)).includes('setup --json'))
  })

  test(`on ${platform} every hint of the doctor names only commands that work there`, async t => {
    const old = await doctor(t, TOO_OLD, [], platform)
    const without = await doctor(t, { compose: null, buildx: null }, [], platform)
    const fixes = text => text.split('\n').filter(line => /^(fix|tip): /.test(line))
    for (const hint of new Set([...fixes(old), ...fixes(without)]))
      await takesCommandsOf(t, hint, platform)
    assert.ok(
      fixes(old).some(line => line.startsWith('fix: ') && says.test(line)),
      old,
    )
    assert.match(without, /^fix: .*install.* buildx plugin/m)
  })
}

test('a platform without its own sentence gets none of another', () => {
  assert.throws(() => tools.updateDockerTool('buildx', 'freebsd'), /Unexpected platform: freebsd/)
})

test('the guide and the package page name the versions the CLI checks', () => {
  for (const page of ['docs/llms-install/troubleshooting.md', 'packages/cli/README.md']) {
    const text = readFileSync(join(import.meta.dirname, '..', page), 'utf8')
    for (const version of [
      tools.MIN_COMPOSE,
      tools.MIN_BUILDX,
      tools.BAKING_COMPOSE,
      tools.MIN_BUILDX_TO_BAKE,
    ])
      assert.ok(text.includes(version), `${page} names ${version}`)
  }
})
