/**
 * Windows starts no program with a command line of more than 32,767 characters, and a lab that built an image failed there on
 * the program text of the build gate. Every command the CLI gives its process runner is measured as it would be on Windows
 * (`helpers/windows-command-line.ts`, which the shared fakes of the other CLI tests use as well). No Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { readImages } from '../packages/cli/src/docker-leftovers.mjs'
import {
  labBoot,
  LAB_COMPOSE_FILE,
  labDown,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { startBuildGate } from '../packages/cli/src/lab-egress-build-gate.mjs'
import { readEngine } from '../packages/cli/src/stack-owner.mjs'
import { quoteWindowsArg } from '../packages/cli/src/windows-command-line.mjs'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { buildGateConfig, withEgressFakes } from './helpers/lab-egress-engine.ts'
import { runMjsSuite } from './helpers/mjs-suite-run.ts'
import {
  fittingEngine,
  fittingRunner,
  tooLongForWindows,
  WINDOWS_LIMIT,
  windowsLine,
} from './helpers/windows-command-line.ts'

const GATE_PROGRAM = readFileSync(
  new URL('../packages/cli/assets/lab-egress/gate.mjs', import.meta.url),
  'utf8',
)
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const many = (count, name) => Array.from({ length: count }, (_, i) => name(i))
const clock = { now: () => 0, sleep: async () => {} }

for (const [what, hosts] of [
  ["today's program", []],
  ['300 allowed hosts', many(300, i => `downloads-${i}.packages.example.com`)],
])
  test(`the build gate starts on Windows with ${what}`, async () => {
    const calls = []
    const buildGates = []
    const engine = withEgressFakes(
      { kovoProject: 'kovo', docker: async () => ok(), compose: async () => ok() },
      { calls, buildGates },
    )
    const gate = await startBuildGate(clock, engine, {
      ...{ project: 'kovo-lab-app-a-00000001', externalServices: [], fakedHosts: [] },
      ...{ reach: { kind: 'locked', hosts }, network: 'kovo-lab-app-a-00000001_kovo-build' },
      ...{ net: { gate: '10.9.9.254' }, deadline: 0 },
    })
    assert.equal(gate.kind, 'started', JSON.stringify(gate))
    // It has the whole program and every host all the same.
    const [{ entrypoint }] = buildGates
    assert.deepEqual(entrypoint, ['node', '--input-type=module', '-e', GATE_PROGRAM])
    const { allow } = buildGateConfig(buildGates[0])
    for (const host of hosts) assert.ok(allow.includes(host), host)
    assert.ok(calls.length > 3)
  })

test('no command of a boot and a removal is too long for a lab with 120 services, 300 build hosts and 300 outside services', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-fits-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    build: ..\n')
  const manifest = {
    buildHosts: many(300, i => `downloads-${i}.packages.example.com`),
    externalServices: many(300, i => ({
      name: `Service ${i}`,
      host: `api-${i}.partner.example.com`,
      mode: 'test',
    })),
  }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const project = labProjectName(repo)
  const names = ['web', ...many(119, i => `background-worker-for-the-queue-${i}`)]
  const args = Object.fromEntries(many(200, i => [`BUILD_SETTING_${i}`, `"value" of setting ${i}`]))
  const service = { build: { context: repo, args }, networks: { default: null } }
  const model = {
    name: project,
    services: Object.fromEntries(names.map(name => [name, { ...service, expose: ['3000'] }])),
    networks: { default: { name: `${project}_default` } },
  }
  const commands = []
  const containers = names.map((_, i) => i.toString(16).padStart(12, '0'))
  const volumes = names.map((_, i) => i.toString(16).padStart(64, '0'))
  let removing = false
  const engine = {
    kovoProject: 'kovo',
    sandbox: idleSandbox(home),
    compose: async command => {
      commands.push(['compose', ...command])
      if (command.includes('config')) return ok(JSON.stringify(model))
      const rows = names.map(Service => JSON.stringify({ Service, State: 'running', Health: '' }))
      return ok(command.includes('ps') ? rows.join('\n') : '')
    },
    docker: async command => {
      commands.push(command)
      const cmd = command.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{"kovo_default":{}}')
      if (command[0] === 'exec' && command[2] === 'node') return ok('200\n')
      if (command[0] === 'exec' && command[2] === 'id') return ok('10001\n')
      if (removing && cmd.startsWith('ps -aq')) return ok(containers.join('\n'))
      if (removing && cmd.startsWith('volume ls -q')) return ok(volumes.join('\n'))
      return ok()
    },
  }
  const buildGates = []
  const fakes = withEgressFakes(engine, { buildGates })
  const answers = {
    workspaceData: { projects: [] },
    createProject: { id: '00000000-0000-4000-8000-0000000000b1' },
    registerLabVendorRoutes: { hosts: [] },
  }
  const result = await labBoot(
    { cwd: repo, ...clock, runner: fittingRunner(async () => assert.fail('a plain folder')) },
    {
      ...{ repo, home, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000 },
      labSource: async () => ({ kind: 'host', path: repo }),
      engine: fakes,
      rpc: async name => answers[name] ?? assert.fail(name),
      enableLocalLab: async () => assert.fail('consent given'),
      onProgress: () => {},
      knownProjectId: null,
      learnBuildHosts: false,
      fetch: async () => assert.fail('no network'),
    },
  )
  assert.equal(result.kind, 'ready', JSON.stringify(result))
  assert.equal(buildGateConfig(buildGates[0]).allow.length > 600, true)
  assert.equal(commands.filter(c => c.includes('build') && c.includes('-f')).length, names.length)

  removing = true
  const removed = await labDown(fakes, home, project, 'remove')
  assert.equal(removed.kind, 'down', JSON.stringify(removed))
  assert.ok(commands.some(c => c[0] === 'volume' && c[1] === 'rm' && c.length > volumes.length))
})

/** A Docker with these images, volumes and containers; each `inspect` answers for what it was asked, and `calls` has them. */
function dockerWith(ids, calls, inspectFails = () => null) {
  const row = {
    image: Id => ({ Id, RepoTags: [], RepoDigests: [] }),
    volume: Name => ({ Name }),
    container: Id => ({ Id, Name: `/${Id}`, Image: '', Ref: '' }),
    network: Name => ({ Name }),
  }
  const answer = async args => {
    if (args[1] === 'inspect') {
      const asked = args.slice(4)
      calls.push({ what: args[0], asked })
      return (
        inspectFails(asked) ?? ok(asked.map(id => `${JSON.stringify(row[args[0]](id))}\n`).join(''))
      )
    }
    return ok((ids[args[0] === 'ps' ? 'container' : args[0]] ?? []).join('\n'))
  }
  return fittingEngine({ docker: answer }).docker
}
const hex = i => i.toString(16).padStart(64, '0')

test("Kovo reads a Docker that has 2,000 images, volumes and containers of the user's", async () => {
  const image = many(2000, i => `sha256:${hex(i)}`)
  const [volume, container] = [many(2000, hex), many(2000, i => hex(i + 5000))]
  const calls = []
  const docker = dockerWith({ image, volume, container, network: ['bridge'] }, calls)
  assert.deepEqual(
    (await readImages(docker)).map(i => i.id),
    image,
  )
  const state = await readEngine(docker)
  assert.deepEqual(
    state.volumes.map(v => v.name),
    volume,
  )
  assert.deepEqual(
    state.containers.map(c => c.id),
    container,
  )
  // Each is asked for once, and in as few commands as the limit allows.
  for (const [what, all] of Object.entries({ image, volume, container })) {
    const runs = calls.filter(c => c.what === what).map(c => c.asked)
    assert.deepEqual(runs.flat(), all)
    const fewest = Math.ceil(windowsLine('docker', all).length / WINDOWS_LIMIT)
    assert.ok(runs.length <= fewest + 1, `${runs.length} commands for the ${what}s`)
  }
  assert.equal(calls.filter(c => c.what === 'network').length, 1, 'a short list stays one command')
})

test('a part of a long list that Docker cannot describe fails the whole reading; what is gone since does not', async () => {
  const volume = many(2000, hex)
  const failsWith = stderr => asked =>
    asked.includes(volume.at(-1)) ? { code: 1, stdout: '', stderr } : null
  const broken = dockerWith({ volume }, [], failsWith('Cannot connect to the Docker daemon'))
  await assert.rejects(readEngine(broken), /could not describe its volumes: Cannot connect/)
  const gone = dockerWith({ volume }, [], failsWith(`Error: No such volume: ${volume.at(-1)}`))
  const { volumes } = await readEngine(gone)
  assert.ok(volumes.length > 1000 && volumes.length < 2000)
})

test('the guard writes a line as Windows gets it, and names a command that is too long', () => {
  const written = args => windowsLine('git', args)
  assert.equal(
    written(['a', '', 'b c', 'C:\\x\\', '\\\\s\\a b\\']),
    'git a "" "b c" C:\\x\\ "\\\\s\\a b\\\\"',
  )
  assert.equal(written(['{"a":1}', 'x\\"']), 'git "{\\"a\\":1}" "x\\\\\\""')
  assert.match(
    windowsLine('docker', ['ps']),
    /^C:\\Windows\\System32\\wsl\.exe -d kovo --exec docker ps$/,
  )
  // The CLI's own quoting, by which it splits lists, says the same.
  for (const arg of ['', 'b c', 'C:\\a b\\', '{"a":1}', 'x\\"', 'a\\\\b" c\\'])
    assert.equal(written([arg]), `git ${quoteWindowsArg(arg)}`)

  const line = 'git -C '.length
  assert.equal(tooLongForWindows('git', ['-C', 'x'.repeat(WINDOWS_LIMIT - 1 - line)]), null)
  assert.match(
    tooLongForWindows('git', ['-C', 'x'.repeat(WINDOWS_LIMIT - line)]),
    /^`git -C x+ …` has 32767 /,
  )
  // Quotes count twice.
  assert.match(
    tooLongForWindows('docker', ['run', '-e', '"'.repeat(17_000)]),
    /^`docker run -e "+ …` has 34/,
  )
})

test('the merge gate fails a test file whose CLI starts a command that is too long, also when the CLI caught the error', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fits-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const util = new URL('../packages/cli/src/util.mjs', import.meta.url).href
  const suite = length => `import test from 'node:test'
import { createContext } from ${JSON.stringify(util)}
const { runner } = createContext({ runner: async () => ({ code: 0 }) })
test('runs a command', async () => {
  await runner('docker', ['run', 'x'.repeat(${length})]).catch(() => {})
})`
  const run = async length => {
    writeFileSync(join(dir, 'app.test.mjs'), suite(length))
    return runMjsSuite(t, 'app.test.mjs', dir)
  }
  const short = await run(1000)
  assert.equal(short.status, 0, short.stderr)
  const long = await run(40_000)
  assert.equal(long.status, 1)
  assert.match(long.stderr, /`docker run x+ …` has 40\d+ characters/)
})
