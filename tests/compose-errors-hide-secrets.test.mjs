/**
 * No error of Docker Compose shows a part of a secret. Compose reads the env files of a lab on every call and quotes what it does
 * not understand in them, so Kovo runs it on a lab only through `labCompose`. Here every command and every step that uses Compose
 * meets a `.kovo/.env` with a broken line: one that was broken before, and one that the user breaks while Compose is at work.
 *
 * Hermetic: temp homes and a Docker made here whose Compose is worse than the real one: it quotes the whole file. What the real one
 * quotes was looked up in Docker Compose 5.6.1. An assertion never prints the output it judges, which could hold the value.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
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
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import {
  labAlias,
  labBoot,
  LAB_COMPOSE_FILE,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { refusedContainer } from '../packages/cli/src/lab-boot-diagnostics.mjs'
import { labEngine } from '../packages/cli/src/lab-engine.mjs'
import { labCompose } from '../packages/cli/src/lab-repo-config.mjs'
import { labLive, labRestore } from '../packages/cli/src/lab-restore.mjs'
import { stopLab } from '../packages/cli/src/lab-stop.mjs'
import { guestLabsScript, labsScript } from '../packages/cli/src/runtime/linux-lab-shutdown.mjs'
import {
  compose,
  materializeStack,
  resolveStackConfig,
  writeState,
} from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { CLI_VERSION } from '../packages/cli/src/version.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

/** Made up, and of no known token shape: only knowing the env file tells that they are secrets. */
const PARTS = ['harbor-lantern-42', 'plum-orchid-77']
const GOOD = `A=1\nAPP_PASSWORD="${PARTS.join(' ')}"\n`
const BROKEN = {
  'a quote that closes early': `A=1\nAPP_PASSWORD="${PARTS[0]}"${PARTS[1]}"\n`,
  'a quote that is never closed': `A=1\nAPP_PASSWORD="${PARTS[0]}\n${PARTS[1]}\n`,
}
const [[, EARLY]] = Object.entries(BROKEN)
/** Compose reads the lines, and then cannot fill in the variable: it quotes the value, and knows no line. */
const MALFORMED = {
  'a variable with a space': `A=1\nAPP_PASSWORD="${PARTS[0]}\${${PARTS[1]} x}"\n`,
  'a variable that is never closed': `A=1\nAPP_PASSWORD=${PARTS[0]}\${${PARTS[1]}\n`,
  'a variable that has to be set': `A=1\nAPP_PASSWORD=${PARTS[0]}\${NO:?${PARTS[1]}}\n`,
}
const NAMES_THE_LINE = /line 2 of \.kovo\/\.env/

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
/** A clock that only waiting moves. */
function newClock() {
  let now = 0
  return { now: () => now, sleep: async ms => void (now += ms), platform: 'linux' }
}

/** @param {string} what @param {unknown} said */
function assertHidden(what, said) {
  const text = typeof said === 'string' ? said : JSON.stringify(said)
  const shown = PARTS.filter(part => text.includes(part)).length
  assert.equal(shown, 0, `${what} shows ${shown} part(s) of the secret`)
}

/** Every file Kovo wrote below its home, its logs too. */
function assertHomeClean(what, home) {
  for (const rel of readdirSync(home, { recursive: true })) {
    const file = join(home, String(rel))
    if (statSync(file).isFile()) assertHidden(`${what}: ${rel}`, readFileSync(file, 'utf8'))
  }
}

const after = (args, flag) => args.filter((_, i) => args[i - 1] === flag)

/**
 * Compose, as far as it reads env files: those it is given, else the `.env` of the project folder or of the folder it runs in. Null
 * when it can read them. @param {string[]} args @param {{ cwd?: string, env?: Record<string, string> }} options
 */
function quotedByCompose(args, { cwd, env = {} } = {}) {
  const [folder = cwd] = after(args, '--project-directory')
  const byItself =
    env.COMPOSE_DISABLE_ENV_FILE === '1' || folder === undefined ? [] : [join(folder, '.env')]
  const given = after(args, '--env-file')
  for (const file of (given.length > 0 ? given : byItself).filter(f => existsSync(f))) {
    const text = readFileSync(file, 'utf8')
    if (Object.values(BROKEN).includes(text))
      return { code: 1, stdout: text, stderr: `failed to read ${file}: line 2: unexpected ${text}` }
    if (Object.values(MALFORMED).includes(text)) {
      const value = text.split('APP_PASSWORD=')[1].trim()
      return { code: 1, stdout: '', stderr: `failed to read ${file}: Invalid template: ${value}` }
    }
  }
  return null
}

/**
 * A computer with Kovo's stack in the user's Docker and a booted lab. `state.breakAt`: the
 * Compose command during which the user saves a broken file; `state.silent`: the app does not answer, so Kovo reads its log.
 */
function computer(t) {
  const h = harness(t)
  const homedir = join(h.home, '..')
  const envFile = join(h.repo, '.kovo', '.env')
  mkdirSync(join(h.repo, '.kovo'))
  writeFileSync(join(h.repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  writeFileSync(envFile, GOOD)
  mkdirSync(h.home, { recursive: true })
  materializeStack(h.home)
  writeState(h.home, { project: 'kovo' })
  const project = labProjectName(h.repo)
  const alias = labAlias(project, 'web')
  const service = { image: 'app-a', expose: ['3000'], networks: { default: null } }
  const model = {
    name: project,
    services: { web: service, api: service },
    networks: { default: { name: `${project}_default` } },
  }
  recordStartedLab(h.home, project, h.repo, {
    ...{
      projectId: '11111111-1111-4111-8111-111111111111',
      origin: `http://${alias}:3000`,
      hostPorts: [],
    },
    restore: {
      args: ['-p', project, '-f', join(h.repo, LAB_COMPOSE_FILE), '--env-file', envFile],
      ...{ override: '{"services":{}}', service: 'web', root: h.repo },
      ...{ network: `${project}_default`, alias, composeFile: LAB_COMPOSE_FILE },
    },
  })
  const state = { silent: false, breakAt: null, text: EARLY, quoted: 0, composed: [], terminal: '' }
  /** What Compose says of Kovo's own stack instead of doing it: `state.says`. */
  const refusedByCompose = args => {
    const isAsked = ['up', 'down', 'ps', 'logs'].some(command => args.includes(command))
    if (state.says === undefined || !isAsked || !args.includes('--project-directory')) return null
    return { code: 1, stdout: '', stderr: state.says }
  }
  const compose = (args, options) => {
    state.composed.push(args)
    if (state.breakAt !== null && args.includes(state.breakAt)) writeFileSync(envFile, state.text)
    const quoted = quotedByCompose(args, options) ?? refusedByCompose(args)
    if (quoted !== null) {
      state.quoted++
      // As the real runner does it: what goes to the terminal, Kovo does not see.
      const { stdio, onLine } = options ?? {}
      if (stdio === 'inherit') state.terminal += quoted.stdout + quoted.stderr
      if (stdio === 'inherit') return { code: quoted.code, stdout: '', stderr: '' }
      for (const line of quoted.stderr.split('\n')) onLine?.(line)
      return quoted
    }
    if (args.includes('version')) return ok('2.40.0\n')
    if (args.includes('--services')) return ok('kovo\ndocker-proxy\n')
    if (args.includes('config')) return ok(JSON.stringify(model))
    if (args.includes('ps'))
      return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
    return ok()
  }
  let running = true
  const docker = (args, options) => {
    const [group] = args
    if (group === 'compose') return compose(args.slice(1), options)
    if (group === 'context') return ok('unix:///var/run/docker.sock\n')
    if (group === 'info') return ok('[]\n')
    if (group === 'version' && args.at(-1) === 'json')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.52' } }))
    if (group === 'version') return ok('29.0.0\n')
    if (group === 'inspect' && args.includes('image'))
      return ok(JSON.stringify({ 'org.opencontainers.image.version': `v${CLI_VERSION}` }))
    if (group === 'logs') return ok('2026-01-01T00:00:00.000000000Z listening\n')
    if (group === 'stop') running = false
    const said = args.join(' ')
    if (said.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
    if (group === 'container' && args.at(-1) === 'kovo0000f00d') {
      const labels = { 'com.docker.compose.project': 'kovo' }
      labels['com.docker.compose.project.working_dir'] = h.home
      return ok(`${JSON.stringify({ Name: '/kovo-kovo-1', Labels: labels, Running: true })}\n`)
    }
    if (said.includes('.NetworkSettings.Networks')) return ok('{}\n')
    if (group === 'exec')
      return state.silent ? { code: 1, stdout: '', stderr: 'no answer' } : ok('200\n')
    if (group !== 'ps') return ok()
    if (said.includes(`project=kovo --filter`)) return ok('kovo0000f00d\n')
    if (said.includes('project=kovo') && !said.includes(project)) return ok()
    if (said.includes('{{.Label "com.docker.compose.project"}}'))
      return ok(running ? `${project}\n` : '')
    if (said.includes('{{.Status}}')) return ok('lab0000web web Up 2 minutes\n')
    return ok(
      running && said.includes(`=${project}`) && !said.includes('sh.kovo') ? 'lab0000web\n' : '',
    )
  }
  const bin = join(homedir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'docker'), '')
  chmodSync(join(bin, 'docker'), 0o755)
  const host = {
    ...{ env: { PATH: bin }, homedir, cwd: h.repo, platform: 'linux', sleep: async () => {} },
    runner: async (command, args, options) =>
      command === 'docker'
        ? docker(args, options)
        : { code: 127, stdout: '', stderr: 'no such program' },
    request: async () => Promise.reject(new Error('no network')),
    // No file of the real computer: an Ubuntu kernel that restricts user namespaces stops `kovo up` before Compose runs.
    readTextFile: path => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
  }
  const kovo = async (...args) => {
    let out = ''
    const say = text => (out += text)
    const setup = { ...h.setup, labBoot, labEngine, gitTopLevel: async () => null }
    const onLab = args[0] === 'lab' ? ['--repo', h.repo] : []
    const code = await runCli([...args, ...onLab], { ...host, stdout: say, stderr: say, setup })
    return { out, code }
  }
  const ctx = createContext({ ...host, stdout: () => {}, stderr: () => {} })
  return {
    ...{ home: h.home, repo: h.repo, envFile, project, state, kovo, ctx },
    engine: withEgressFakes(labEngine(ctx, h.home), { labRuns: ['web'] }),
  }
}

/**
 * Every command that runs Compose, or tells of a lab whose env file is broken. `names`: it needs the file, and says which line to
 * fix; `does`: what else shows that it got as far as the lab.
 */
const COMMANDS = [
  { args: ['lab', 'address', 'http://api:3001'], names: true },
  { args: ['lab', 'boot'], names: true },
  { args: ['lab', 'logs'], does: /listening/ },
  { args: ['lab', 'down'], does: /lab is down|Removed|removed/ },
  { args: ['down'], does: /Stopped the lab of/ },
  { args: ['uninstall'], does: /lab/ },
]

for (const [what, text] of Object.entries(BROKEN))
  for (const { args, names = false, does = /./ } of COMMANDS)
    test(`kovo ${args.join(' ')} shows no part of a secret when .kovo/.env has ${what}`, async t => {
      for (const json of [['--json'], []]) {
        const pc = computer(t)
        writeFileSync(pc.envFile, text)
        const { out } = await pc.kovo(...args, ...json)
        const form = json.length > 0 ? 'the JSON answer' : 'the plain text'
        assertHidden(form, out)
        assert.ok(does.test(out), `${form} does not say that the command did its work`)
        assert.equal(
          pc.state.quoted,
          0,
          `${form}: Compose was asked although it cannot read the file`,
        )
        if (names) assert.ok(NAMES_THE_LINE.test(out), `${form} does not name the line`)
        if (existsSync(pc.home)) assertHomeClean(form, pc.home)
      }
    })

test('a file the user breaks while Compose reads it shows no part of a secret in the answer of lab address', async t => {
  for (const text of Object.values(BROKEN))
    for (const json of [['--json'], []]) {
      const pc = computer(t)
      Object.assign(pc.state, { breakAt: 'config', text })
      const { out } = await pc.kovo('lab', 'address', 'http://api:3001', ...json)
      assert.equal(pc.state.quoted, 1)
      assertHidden('the answer', out)
      assert.ok(NAMES_THE_LINE.test(out), 'the answer does not name the line')
    }
})

const bootInput = pc => ({
  ...{
    repo: pc.repo,
    engine: pc.engine,
    home: pc.home,
    composeFile: LAB_COMPOSE_FILE,
    service: 'web',
    port: 3000,
  },
  labSource: async () => ({ kind: 'host', path: pc.repo }),
  rpc: async name => (name === 'workspaceData' ? { projects: [] } : {}),
  enableLocalLab: async () => assert.fail('consent given'),
  ...{ onProgress: () => {}, knownProjectId: null, learnBuildHosts: false },
  fetch: async () => assert.fail('no network'),
})

test('a boot and a restore show no part of a secret when the file breaks while they run, in the result or the log', async t => {
  for (const [name, start] of [
    ['boot', pc => labBoot({ ...pc.ctx, ...newClock() }, bootInput(pc))],
    ['restore', pc => labRestore(newClock(), bootInput(pc))],
  ])
    for (const breakAt of ['config', 'up', 'logs']) {
      const pc = computer(t)
      Object.assign(pc.state, { breakAt, silent: breakAt === 'logs' })
      const result = await start(pc)
      // Once the lab file is checked, Compose reads what Kovo kept of the env files: never the broken one.
      const isRead = breakAt === 'config'
      assert.equal(result.kind === 'failed' && result.stage === 'validate', isRead, result.hint)
      assert.equal(pc.state.quoted > 0, isRead, `${name}: Compose quoted the file at ${breakAt}?`)
      assertHidden(`${name}, broken at ${breakAt}`, result)
      assert.equal(
        NAMES_THE_LINE.test(JSON.stringify(result)),
        isRead,
        `${name} names the line at ${breakAt}?`,
      )
      assertHomeClean(`${name}, broken at ${breakAt}`, pc.home)
    }
})

test('the check whether a lab runs, and its stop, are not held up by a broken file', async t => {
  const pc = computer(t)
  writeFileSync(pc.envFile, EARLY)
  // The folder a command of Kovo's runs in may have such a file as well.
  writeFileSync(join(pc.home, '.env'), EARLY)
  assertHidden(
    'the check',
    await labLive(newClock(), pc.engine, pc.home, pc.repo, async () => true, 0),
  )
  const stopped = await stopLab(newClock(), pc.engine, pc.home, pc.project)
  assert.deepEqual(stopped, { kind: 'stopped' })
  assert.ok(
    pc.state.composed.some(args => args.at(-1) === 'stop'),
    'the lab was not stopped in order',
  )
  assert.equal(pc.state.quoted, 0)
})

test("a broken .env of Kovo's own home is named by line in kovo down, status and uninstall", async t => {
  for (const command of ['down', 'status', 'uninstall'])
    for (const json of [['--json'], []]) {
      const pc = computer(t)
      writeFileSync(join(pc.home, '.env'), EARLY)
      const { out } = await pc.kovo(
        command,
        ...(command === 'status' ? ['--url', 'http://127.0.0.1:8000'] : []),
        ...json,
      )
      assertHidden(`kovo ${command} ${json}`, out)
      assert.equal(pc.state.quoted, 0, `kovo ${command}: Compose was asked`)
      if (command !== 'uninstall') assert.match(out.replaceAll(pc.home, ''), /line 2 of \/\.env/)
    }
})

const OWN_FILE_COMMANDS = [
  ['up'],
  // The server is silent while its container runs: nobody can say whether a scan does.
  ['upgrade', '--force'],
  ['down'],
  ['down', '--volumes'],
  ['status', '--url', 'http://127.0.0.1:8000'],
  ['logs'],
  ['uninstall'],
  ['uninstall', '--purge'],
]

for (const [what, text] of Object.entries(MALFORMED))
  for (const args of OWN_FILE_COMMANDS)
    test(`kovo ${args.join(' ')} shows no part of a secret when Kovo's own .env has ${what}`, async t => {
      for (const json of [['--json'], []]) {
        const pc = computer(t)
        writeFileSync(join(pc.home, '.env'), text)
        const { out } = await pc.kovo(...args, ...json)
        const form = json.length > 0 ? 'the JSON answer' : 'the plain text'
        assert.ok(pc.state.quoted > 0, `${form}: Compose never quoted the file`)
        assertHidden(form, out)
        assertHidden(`${form}, what Compose wrote to the terminal,`, pc.state.terminal)
        assert.ok(out.includes('[APP_PASSWORD from '), `${form} does not name the setting`)
        if (existsSync(pc.home)) {
          rmSync(join(pc.home, '.env'), { force: true })
          assertHomeClean(form, pc.home)
        }
      }
    })

/** Made-up values of every shape a setting has. Each word with `zq` in it is a part of a secret. */
const SHAPES = [
  'zqplum',
  'zqplum:zqorchid',
  'zqplum:zqorchid:zqlantern',
  'zqplum-zqorchid_zqlantern',
  'postgres://zqplum:zqorchid@zqlantern:5432/zqfern',
  'https://zqplum.example/zqorchid?zqlantern=zqfern&x=zqmoss#zqreed',
  '12zqplum',
  '5432:zqplum',
  'zqplum99zqorchid',
  'ZQPLUM/ZQORCHID',
  'zqplum,zqorchid;zqlantern',
  'zqplum$zqorchid-zqlantern',
  'zqplum${X:-${zqorchid:-zqlantern}}',
  'zqplum${NO:?zqorchid zqlantern}',
  "'zqplum zqorchid'",
  '"zqplum\\nzqorchid"',
  '"zqplum\nzqorchid\nzqlantern"',
  '{"zqplum":"zqorchid"}',
  'kovo-zqplum',
  'kovo-kovo-zqplum',
  'KOVO.ZQPLUM',
]
/** What Docker Compose 5.6.1 says around a piece of a value, and a sentence that Kovo does not know. */
const SAYINGS = [
  piece => `invalid IP address: ${piece}`,
  piece => `invalid hostPort: ${piece}`,
  piece => `services.kovo.mem_limit unknown unit ${piece}`,
  piece => `invalid reference format: ${piece}`,
  piece => `service "kovo" depends on undefined service ${piece}`,
  piece =>
    `time="2026-12-28T10:00:00Z" level=warning msg="The \\"${piece}\\" variable is not set."`,
  piece =>
    `Error response from daemon: failed to start: exec: "${piece}": executable file not found`,
  piece => ` Container kovo-kovo-1 Error ${piece}\nError response from daemon: ${piece}`,
  piece => `a new kind of trouble with ${piece}\nand ${piece} after it`,
]
/** Every piece Compose can cut out of a value: from the start of one word to the end of another. */
function cutsOf(value) {
  const words = [...value.replaceAll('\\n', '\n').matchAll(/\p{L}+|\p{N}+/gu)]
  const cuts = words.flatMap((from, i) =>
    words.slice(i).map(to => from.input.slice(from.index, to.index + to[0].length)),
  )
  return [...new Set(cuts)].filter(cut => /zq/i.test(cut))
}

/** Compose on Kovo's own stack, with `envText` in its `.env`; `seen` is all that a user or an agent gets to see. */
function ownStack(t) {
  const pc = computer(t)
  const state = { stdout: '', stderr: '', seen: '' }
  const ctx = {
    ...pc.ctx,
    err: line => (state.seen += `${line}\n`),
    stackRuntime: {
      ...{ kind: 'ready', engine: 'docker', dockerHost: null },
      ...{ dockerArgv: a => ['docker', ...a], composeArgv: a => ['compose', ...a] },
    },
    runner: async (command, args, options) => {
      if (command !== 'compose') return pc.ctx.runner(command, args, options)
      for (const line of state.stderr.split('\n')) options.onLine?.(line)
      if (options.stdio === 'inherit') state.seen += state.stderr
      return { code: 1, stdout: state.stdout, stderr: state.stderr }
    },
  }
  const run = (args, options) => compose(ctx, resolveStackConfig(ctx, pc.home), args, options)
  const ask = async (args, options) => {
    state.seen = ''
    const { stderr } = await run(args, options)
    // The random name of the home can spell a part of a value.
    return (state.seen + stderr).replaceAll(pc.home, '<home>')
  }
  return { pc, state, run, ask, env: text => writeFileSync(join(pc.home, '.env'), text) }
}

test("no made-up value in Kovo's own .env shows a part of itself, wherever Compose cuts it", async t => {
  const { state, ask, env } = ownStack(t)
  let asked = 0
  const shown = new Set()
  for (const shape of SHAPES) {
    env(`KOVO_PORT=8123\nAPP_PASSWORD=${shape}\n`)
    for (const cut of cutsOf(shape))
      for (const [i, say] of SAYINGS.entries()) {
        state.stderr = say(cut)
        for (const [args, options] of [
          [['ps']],
          [['ps'], { stdio: 'inherit' }],
          [['logs'], { stdio: 'inherit' }],
          [['exec', '-T', 'kovo', 'cat', '/data/bootstrap']],
        ]) {
          asked++
          if (/zq/i.test(await ask(args, options)))
            shown.add(`value ${SHAPES.indexOf(shape)}, saying ${i}, ${args}`)
        }
      }
  }
  assert.ok(asked > 783, `only ${asked} were asked`)
  assert.deepEqual([...shown], [])
})

test('an error of Compose from exec is told like any other, and what the program printed on stdout stays readable', async t => {
  const { state, run, env } = ownStack(t)
  env(`APP_PASSWORD=sandbox-${PARTS[0]}\n`)
  state.stdout = `kovo-sandbox-probe: launch_failed ${PARTS[0]} sandbox-${PARTS[0]}`
  state.stderr = `invalid IP address: ${PARTS[0]}`
  const inContainer = await run(['exec', '-T', 'kovo', 'node'])
  assertHidden('the error', inContainer.stderr)
  assert.match(inContainer.stderr, /something else where an IP address belongs/)
  // Whole values only: the word `sandbox` of the value is one of the program's own.
  assert.match(
    inContainer.stdout,
    /^kovo-sandbox-probe: launch_failed \S+ \[APP_PASSWORD from .*\]$/,
  )
  // With a terminal in the container both streams are one.
  state.stdout = state.stderr
  assertHidden('one stream of both', await run(['exec', 'kovo', 'node']))
})

for (const args of [['up'], ['down'], ['status', '--url', 'http://127.0.0.1:8000'], ['logs']])
  test(`kovo ${args[0]} tells a problem that quotes a part of a value in Kovo's own words`, async t => {
    for (const json of [['--json'], []]) {
      const pc = computer(t)
      const env = join(pc.home, '.env')
      writeFileSync(env, `APP_PASSWORD=${PARTS.join(':')}:x\n`)
      writeFileSync(
        join(pc.home, 'compose.override.yml'),
        'services:\n  kovo:\n    ports: ["${APP_PASSWORD}:80"]\n',
      )
      pc.state.says = `invalid IP address: ${PARTS[0]}`
      const { out } = await pc.kovo(...args, ...json)
      const form = `kovo ${args[0]} ${json}`
      assertHidden(form, out + pc.state.terminal)
      assert.match(out, /a port mapping has something else where an IP address belongs/, form)
      assert.ok(out.includes(`[APP_PASSWORD from ${env}]`), `${form} does not name the setting`)
      assert.match(out, /compose\.override\.yml uses it in line 3/, form)
      assert.match(out, /in your own terminal: `docker compose .*config --quiet`/, form)
    }
  })

test('what Kovo itself reads in an error, and the names of its containers, survive the hiding', async t => {
  const { state, ask, env } = ownStack(t)
  env('PUID=1000\nDB=postgres://kovo:zqplum@db/kovo\n')
  state.stderr = ' Container kovo-kovo-1 Error\nport 8123 is already allocated'
  assert.equal(await ask(['ps']), state.stderr)
  state.stderr = 'kovo-1  | zqplum at postgres://kovo:zqplum@db/kovo\nkovo-1  | user 7 of the db'
  const logs = await ask(['logs'], { stdio: 'inherit' })
  assert.match(logs, /^kovo-1  \| zqplum at \[DB from .*\]\nkovo-1  \| user 7 of the db\n$/)

  const pc = computer(t)
  writeFileSync(join(pc.home, '.env'), 'PUID=1000\n')
  pc.state.says =
    'mkdir /sys/fs/cgroup/user.slice/user-1000.slice/docker-1.scope: permission denied'
  const { out } = await pc.kovo('up')
  assert.match(out, /no systemd user session/)
})

test("a plain setting of Kovo's own stays readable in an error of Compose, and a file without a secret leaves it the terminal", async t => {
  const pc = computer(t)
  writeFileSync(join(pc.home, '.env'), `KOVO_PORT=8123\nAPP_PASSWORD=${PARTS[0]}\n`)
  const seen = []
  const stderr = `port 8123 is already allocated: ${PARTS[0]}`
  const answer = { code: 1, stdout: '', stderr }
  const fake = {
    ...{ kind: 'ready', engine: 'docker', dockerHost: null },
    dockerArgv: a => ['docker', ...a],
  }
  const ctx = {
    ...pc.ctx,
    stackRuntime: { ...fake, composeArgv: a => ['compose', ...a] },
    runner: async (command, args, options) =>
      command === 'compose'
        ? (seen.push(options.stdio), answer)
        : pc.ctx.runner(command, args, options),
  }
  const config = resolveStackConfig(ctx, pc.home)
  const read = await compose(ctx, config, ['ps'])
  assertHidden('the error', read)
  assert.ok(read.stderr.startsWith('port 8123 is already allocated: [APP_PASSWORD from '))
  await compose(ctx, config, ['logs'], { stdio: 'inherit' })
  writeFileSync(join(pc.home, '.env'), 'KOVO_PORT=8123\n')
  await compose(ctx, config, ['logs'], { stdio: 'inherit' })
  assert.deepEqual(seen, [undefined, 'inherit-stdout', 'inherit'])
})

test('the runner hands over each line of stderr, and leaves stdout to the terminal', () => {
  const util = new URL('../packages/cli/src/util.mjs', import.meta.url).href
  const script = `import { defaultRunner } from ${JSON.stringify(util)}
const lines = []
const child = 'console.log("shown"); console.error("one"); console.error("two"); process.exitCode = 3'
const options = { stdio: 'inherit-stdout', onLine: line => lines.push(line) }
const { code, stdout } = await defaultRunner(process.execPath, ['-e', child], options)
console.log(JSON.stringify({ code, stdout, lines }))`
  const ran = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
  })
  const [shown, result] = ran.stdout.trim().split('\n')
  assert.equal(shown, 'shown')
  assert.deepEqual(JSON.parse(result), { code: 3, stdout: '', lines: ['one', 'two'] })
  assert.equal(ran.stderr, '')
})

/** `labCompose` over a Compose that answers `result`, with `envText` in `.kovo/.env`. */
function bound(t, envText, result) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-shop-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', '.env'), envText)
  const project = labProjectName(repo)
  const seen = []
  const engine = {
    compose: async (args, options) => {
      seen.push({ args, env: options.env })
      options.onLine?.(result(project).stderr)
      return { stdout: '', ...result(project) }
    },
  }
  return {
    project,
    seen,
    lab: labCompose(engine, { repo, project, args: ['-p', project], env: { KEY: 'k' } }),
  }
}

test('what Compose says of a file it can read has no value either, also around a variable in the value', async t => {
  const said = [
    [`P=${PARTS[0]}\n`, `invalid IP address: ${PARTS[0]}`],
    // Compose takes `$plum` for a variable, warns about it by name and goes on with the rest.
    [
      `P=harbor-lantern-42$plum-orchid-77\n`,
      'The "plum" variable is not set. invalid hostPort: harbor-lantern-42-orchid-77',
    ],
    [`P="${PARTS[0]}\${${PARTS[1]} x}"\n`, `Invalid template: "${PARTS[0]}\${${PARTS[1]} x}"`],
    [`P=${PARTS[0]}\${NO:?${PARTS[1]}}\n`, `required variable NO is missing a value: ${PARTS[1]}`],
  ]
  for (const [env, stderr] of said) {
    const { lab } = bound(t, env, () => ({ code: 1, stderr }))
    const lines = []
    const result = await lab(['config'], { onLine: line => lines.push(line) })
    assertHidden('the error', result)
    assertHidden('a line while it runs', lines.join('\n'))
    assert.ok(!/"plum"|orchid/.test(result.stderr), 'the error shows a piece around the variable')
    assert.ok(
      result.stderr.includes('[P from .kovo/.env]'),
      'the error does not say what was left out',
    )
  }
})

test('the names Compose makes up stay whole when a value is the same word, so Kovo still finds the failed service', async t => {
  const error = 'Error response from daemon: no such image'
  const model = { services: { web: {}, db: {} } }
  for (const line of [() => 'service:db:1', project => `Container ${project}-db-1`]) {
    const { lab } = bound(t, 'DB_HOST=db\nAPP=kovo\n', project => ({
      code: 1,
      stderr: ` ${line(project)} Error ${error}\n${error}`,
    }))
    const { stderr } = await lab(['up'])
    const { project } = bound(t, '', () => ({ code: 0, stderr: '' }))
    assert.deepEqual(refusedContainer(stderr, project, model).kind, 'refused')
  }
})

test('a call that works gets its answer as it is, with the lab arguments and only the variables Kovo gives it', async t => {
  const stdout = JSON.stringify({ services: { web: { environment: { P: PARTS[0] } } } })
  const { lab, seen, project } = bound(t, `P=${PARTS[0]}\n`, () => ({
    code: 0,
    stdout,
    stderr: '',
  }))
  assert.equal((await lab(['config'])).stdout === stdout, true, 'the model changed')
  assert.deepEqual(seen, [{ args: ['-p', project, 'config'], env: { KEY: 'k' } }])
})

test("the engine's stop script stops the labs in a folder whose .env Compose cannot read, and prints nothing of it", t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-stop-script-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const docker = join(root, 'docker')
  // Like Compose: `.env` of this folder unless it is told not to.
  const program = `#!/bin/sh
case "$1 $*" in
  *"compose "*) [ "$COMPOSE_DISABLE_ENV_FILE" = 1 ] || { cat .env >&2; exit 1; }; echo "$3" >>stopped ;;
  "ps "*" -q "*) echo id1 ;;
  "ps "*) echo kovo-lab-shop-1a2b ;;
esac
`
  writeFileSync(docker, program, { mode: 0o755 })
  writeFileSync(join(root, '.env'), EARLY)
  const [labsToStart, stopTimes] = [join(root, 'again'), join(root, 'times')]
  for (const [name, text] of [
    ['native', labsScript({ root, docker, labsToStart, stopTimes })],
    ['guest', guestLabsScript(labsToStart, stopTimes)],
  ]) {
    rmSync(join(root, 'stopped'), { force: true })
    const env = { PATH: `${root}:/usr/bin:/bin`, XDG_RUNTIME_DIR: root }
    const { stdout, stderr } = spawnSync('/bin/sh', ['-c', text, 'sh', 'stop'], {
      cwd: root,
      env,
      encoding: 'utf8',
    })
    assertHidden(name, stdout + stderr)
    assert.equal(readFileSync(join(root, 'stopped'), 'utf8'), 'kovo-lab-shop-1a2b\n', name)
  }
})
