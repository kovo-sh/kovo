/**
 * A lab on Docker Desktop for Windows. Its `docker` finds compose and buildx below `ProgramFiles` alone, so a lab command that
 * hides this variable from it has no compose. The stand-in here is a real program that looks for its plug-in the same way, and
 * without it says what `docker` says (recorded from 29.9.2). And where Compose is missing, the lab blames the computer, not the file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  labBoot,
  LAB_COMPOSE_FILE,
  labEngine,
  labHostEnv,
  labProjectName,
} from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { stopLab } from '../packages/cli/src/lab-stop.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { recordStartedLab } from './helpers/started-lab.mjs'

const standIn = { skip: process.platform === 'win32' ? 'the stand-in is a script' : false }

/** `docker`, which reads the names of its environment as Windows does: in any case. */
const DOCKER = `#!${process.execPath}
const { existsSync, writeFileSync } = require('node:fs')
const { join } = require('node:path')
const args = process.argv.slice(2)
const env = Object.fromEntries(Object.entries(process.env).map(([name, value]) => [name.toUpperCase(), value]))
const say = text => process.stdout.write(text + '\\n')
const refuse = (code, text) => { process.stderr.write(text + '\\n'); process.exit(code) }
if (args[0] !== 'compose') {
  if (args[0] === 'version') say('29.10.2')
  if (args[0] === 'ps' && args[1] === '-q') say('c0ffee')
  process.exit(0)
}
const plugins = join(env.PROGRAMFILES ?? '', 'Docker', 'cli-plugins', 'docker-compose.exe')
if (env.PROGRAMFILES === undefined || !existsSync(plugins)) {
  const flag = args.slice(1).find(arg => arg.startsWith('-'))
  const usage = '\\n\\nUsage:  docker [OPTIONS] COMMAND [ARG...]\\n\\nRun \\'docker --help\\' for more information'
  if (flag === undefined) refuse(1, 'docker: unknown command: docker compose')
  refuse(125, (flag.startsWith('--') ? 'unknown flag: ' + flag : "unknown shorthand flag: '" + flag[1] + "' in " + flag) + usage)
}
writeFileSync(join(__dirname, 'compose-env.json'), JSON.stringify(process.env))
if (args.includes('version')) say('5.8.1')
else if (args.includes('config'))
  say(JSON.stringify({ services: { web: { image: 'app-a', privileged: true, networks: { default: null } } }, networks: { default: {} } }))
`

/** The variables that this system itself gives a program started without any: macOS adds `__CF_USER_TEXT_ENCODING`. */
function ownVariables() {
  const print = 'console.log(JSON.stringify(Object.keys(process.env)))'
  const bare = spawnSync(process.execPath, ['-e', print], { env: {}, encoding: 'utf8' })
  assert.equal(bare.status, 0, bare.stderr)
  return JSON.parse(bare.stdout)
}

/** The variables of a Windows shell, with a `docker` in the PATH; `names`: how this shell writes the two that plug-ins are below. */
function computer(
  t,
  { hasPlugin = true, names = ['ProgramFiles', 'ProgramData'], platform = 'win32' } = {},
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-docker-desktop-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [bin, programs, home, repo] = ['bin', 'Program Files', 'home', 'app-a'].map(name =>
    join(root, name),
  )
  const plugins = join(programs, 'Docker', 'cli-plugins')
  for (const folder of [bin, plugins, home, join(repo, '.kovo')])
    mkdirSync(folder, { recursive: true })
  writeFileSync(join(bin, 'docker'), DOCKER, { mode: 0o755 })
  if (hasPlugin) writeFileSync(join(plugins, 'docker-compose.exe'), '')
  writeFileSync(
    join(repo, LAB_COMPOSE_FILE),
    'services:\n  web:\n    image: app-a\n    privileged: true\n',
  )
  const ctx = {
    ...{ cwd: repo, homedir: root, platform, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: (command, args, options) =>
      defaultRunner(command === 'docker' ? join(bin, 'docker') : command, args, options),
    env: {
      ...{ PATH: bin, [names[0]]: programs, [names[1]]: join(root, 'ProgramData') },
      ...{ APP_SECRET: 'hunter2', COMPOSE_PROFILES: 'all', DOCKER_DEFAULT_PLATFORM: 'linux/386' },
    },
    stackRuntime: {
      ...{ kind: 'ready', engine: 'docker-desktop' },
      composeArgv: args => ['docker', 'compose', ...args],
      dockerArgv: args => ['docker', ...args],
    },
  }
  const engine = labEngine(ctx, home)
  const labSource = async () => ({ kind: 'host', path: repo })
  const input = { repo, home, engine, labSource, onProgress: () => {} }
  const unused = name => async () => assert.fail(name)
  const boot = () =>
    labBoot(ctx, {
      ...{ ...input, composeFile: LAB_COMPOSE_FILE, service: null, port: null },
      ...{ knownProjectId: null, learnBuildHosts: false, force: false },
      ...{ rpc: unused('rpc'), enableLocalLab: unused('consent'), fetch: unused('fetch') },
    })
  return { ctx, engine, repo, home, input, boot }
}

test(
  'a lab command on Docker Desktop finds compose, however the shell writes the names',
  standIn,
  async t => {
    for (const names of [
      ['ProgramFiles', 'ProgramData'],
      ['PROGRAMFILES', 'PROGRAMDATA'],
      ['programfiles', 'programdata'],
    ]) {
      const { boot, engine } = computer(t, { names })
      const said = await engine.compose(['-p', 'kovo-lab-a', 'version', '--short'])
      assert.deepEqual([said.code, said.stdout], [0, '5.8.1\n'], said.stderr)
      // Compose has read the lab file: the boot now stops at what that file says.
      const result = await boot()
      assert.deepEqual(
        [result.kind, result.stage, result.fixBy],
        ['failed', 'validate', 'compose_file'],
      )
      assert.match(result.hint, /privileged/)
    }
  },
)

test('compose still gets nothing else of the shell', standIn, async t => {
  const { ctx, engine } = computer(t)
  const { APP_SECRET: _1, COMPOSE_PROFILES: _2, DOCKER_DEFAULT_PLATFORM: _3, ...needed } = ctx.env
  assert.deepEqual(labHostEnv(ctx.env), needed)
  // Close to the two names, and not read by docker, compose or buildx.
  assert.deepEqual(
    labHostEnv({ 'ProgramFiles(x86)': 'a', ProgramW6432: 'b', ALLUSERSPROFILE: 'c' }),
    {},
  )
  const said = await engine.compose(['version'], { env: { GIVEN: 'by Kovo' } })
  assert.equal(said.code, 0, said.stderr)
  const got = JSON.parse(readFileSync(join(ctx.env.PATH, 'compose-env.json'), 'utf8'))
  for (const name of ownVariables()) delete got[name]
  assert.deepEqual(got, { ...needed, GIVEN: 'by Kovo', WSLENV: 'GIVEN' })
})

test('a lab stops in order on Docker Desktop', standIn, async t => {
  const { ctx, engine, repo, home } = computer(t)
  const calls = []
  const watched = {
    ...engine,
    compose: async (args, options) => {
      const said = await engine.compose(args, options)
      calls.push([args.at(-1), said.code])
      return said
    },
  }
  const stopped = await stopLab(ctx, watched, home, labProjectName(repo))
  assert.deepEqual(stopped, { kind: 'stopped' })
  assert.deepEqual(calls, [['stop', 0]])
})

const GET = {
  linux: /Run `kovo setup --json`: Kovo then installs a Compose of its own/,
  darwin: /Run `kovo setup --json`: Kovo then installs a Compose of its own/,
  win32: /Update Docker Desktop or install it again/,
}

/** @param {any} result */
function blamesTheComputer(result, platform) {
  assert.deepEqual(
    [result.kind, result.stage, result.fixBy],
    ['failed', 'validate', 'this_computer'],
    result.hint,
  )
  assert.match(result.hint, /finds no Docker Compose that runs.*not a mistake in the lab file/)
  assert.match(result.hint, GET[platform])
  assert.match(result.hint, /Then retry `kovo lab boot --json`\.$/)
  assert.doesNotMatch(result.hint, /[Ff]ix the (lab )?file|Usage:/)
}

for (const platform of Object.keys(GET)) {
  test(`without the compose plug-in a boot on ${platform} says how to get it`, standIn, async t => {
    blamesTheComputer(await computer(t, { hasPlugin: false, platform }).boot(), platform)
  })

  test(
    `without the compose plug-in a restart on ${platform} says how to get it`,
    standIn,
    async t => {
      const { ctx, input, repo, home } = computer(t, { hasPlugin: false, platform })
      const project = labProjectName(repo)
      const file = join(repo, LAB_COMPOSE_FILE)
      recordStartedLab(home, project, repo, {
        ...{ projectId: 'p1', origin: 'http://app-a-web:3000', hostPorts: [] },
        restore: {
          ...{
            args: ['-p', project, '-f', file],
            override: '{"services":{}}',
            service: 'web',
            alias: 'app-a-web',
          },
          ...{ network: `${project}_default`, root: repo, composeFile: LAB_COMPOSE_FILE },
        },
      })
      const refuse = async () => assert.fail('not reached')
      blamesTheComputer(await labRestore(ctx, { ...input, rpc: refuse, fetch: refuse }), platform)
    },
  )
}
