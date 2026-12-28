/**
 * The install guide tells agents to pass `--json` to every command and to read one `kovo.agent/v1` envelope from stdout. So
 * every `kovo` command that the guide or a message of the CLI names has to take it. The commands are read from the guide,
 * the CLI's sources and its own help: one that is named tomorrow is checked tomorrow. No Docker, network or real home.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { parseAgentEnvelope } from '../src/shared/agent-contract/envelope.ts'
import { harness } from './helpers/cli-setup-harness.ts'

const ROOT = join(import.meta.dirname, '..')
const TOKEN = 'b'.repeat(64)
/** An MCP server: its stdout belongs to that protocol, so `--json` is refused, in an envelope like any wrong option. */
const SPEAKS_ANOTHER_PROTOCOL = 'mcp'

const filesOf = (dir, ending) =>
  readdirSync(join(ROOT, dir), { recursive: true, encoding: 'utf8' })
    .filter(name => name.endsWith(ending))
    .map(name => join(ROOT, dir, name))

/** Run the CLI where nothing is installed: every program is missing and nothing answers. */
async function run(t, argv, more = {}) {
  const h = harness(t)
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    ...{ env: { KOVO_HOME: h.home, KOVO_DISABLE_UPDATE_CHECK: '1' }, homedir: join(h.home, '..') },
    ...{ cwd: h.repo, platform: 'linux', pollMs: 1, sleep: async () => {} },
    runner: async () => ({ code: 127, stdout: '', stderr: 'not installed (test runner)' }),
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
    stdout: s => (stdout += s),
    stderr: s => (stderr += s),
    setup: h.setup,
    personaIo: {
      readStdin: async () => ({ kind: 'tty' }),
      prompt: async () => ({ kind: 'no_tty' }),
    },
    ...more,
  })
  return { code, stdout, stderr }
}

/** Every command of the CLI as its help lists them: `down`, `lab boot`, ... @returns {Promise<string[]>} */
async function documented(t) {
  const main = (await run(t, ['--help'])).stdout
  const out = []
  for (const [, command] of main.matchAll(/^ {2}([a-z]+) {2,}/gm)) {
    const { stdout } = await run(t, [command, '--help'])
    const usage = [
      ...stdout.matchAll(new RegExp(`^\\s*(?:Usage: )?kovo ${command} ([a-z|]+)`, 'gm')),
    ]
    const subs = new Set(usage.flatMap(m => m[1].split('|')))
    out.push(...(subs.size === 0 ? [command] : [...subs].map(sub => `${command} ${sub}`)))
  }
  return out
}

/** Every command that a text names. @param {string[]} commands @param {string} text */
const namedIn = (commands, text) =>
  commands.filter(c => new RegExp(`\\bkovo(?:\\.cmd"?)? ${c}(?![\\w-])`).test(text))

const guide = () =>
  [join(ROOT, 'docs/llms-install.md'), ...filesOf('docs/llms-install', '.md')]
    .map(file => readFileSync(file, 'utf8'))
    .join('\n')
const messages = () =>
  filesOf('packages/cli/src', '.mjs')
    .map(file => readFileSync(file, 'utf8'))
    .join('\n')

/** The one envelope of a call. */
function envelopeOf({ code, stdout, stderr }, what) {
  assert.match(stdout, /^\{.*\}\n$/, `${what} --json printed no envelope: ${stdout}${stderr}`)
  const envelope = parseAgentEnvelope(JSON.parse(stdout))
  assert.equal(envelope.exitCode, code, what)
  return envelope
}

test('every command that the guide or a message names takes --json and answers with one envelope', async t => {
  const commands = await documented(t)
  const named = namedIn(commands, `${guide()}\n${messages()}`)
  for (const known of ['down', 'logs', 'up', 'lab boot', 'persona add', 'runs inspect'])
    assert.ok(named.includes(known), `${known} is found`)
  for (const command of named.filter(c => c !== SPEAKS_ANOTHER_PROTOCOL)) {
    const takesArgument = /^(runs|persona|target) /.test(command) && !command.endsWith(' list')
    const session = /^(runs|persona) /.test(command)
      ? ['--url', 'http://127.0.0.1:9', '--token', TOKEN]
      : []
    const argv = [...command.split(' '), ...(takesArgument ? ['x'] : []), ...session, '--json']
    const envelope = envelopeOf(await run(t, argv), command)
    assert.equal(envelope.command, command)
    assert.doesNotMatch(
      String(envelope.data.message),
      /Unknown (?:option|command|subcommand)/,
      command,
    )
  }
})

test('a wrong option of any command is one usage envelope too, also for the MCP server', async t => {
  for (const command of await documented(t)) {
    const envelope = envelopeOf(
      await run(t, [...command.split(' '), '--no-such', '--json']),
      command,
    )
    assert.equal(envelope.status, 'usage', command)
    assert.match(String(envelope.data.message), /--no-such/, command)
  }
  assert.equal(envelopeOf(await run(t, ['mcp', '--json']), 'mcp').status, 'usage')
})

/** A Kovo home with a stack, and the answers of its Docker. */
function stack(t, answers = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-json-stack-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, '.kovo'))
  writeFileSync(join(home, '.kovo', 'docker-compose.yml'), 'services: {}\n')
  const runner = async (_program, args) => {
    const cmd = args.join(' ')
    const hit = Object.keys(answers).find(key => cmd.includes(key))
    return { code: 0, stdout: '', stderr: '', ...(hit === undefined ? {} : answers[hit]) }
  }
  return {
    env: { KOVO_HOME: join(home, '.kovo'), KOVO_DOCKER_SOCK: '/run/d.sock' },
    homedir: home,
    runner,
  }
}

test('down --json says in the envelope what it stopped and kept', async t => {
  const result = await run(t, ['down', '--json'], stack(t))
  const { status, data } = envelopeOf(result, 'down')
  assert.equal(status, 'ok', result.stdout)
  assert.match(String(data.message), /^Stack stopped\. Data volumes kept/)
  assert.equal(result.stderr, '')
})

test('down --json that fails is one error envelope', async t => {
  const result = await run(
    t,
    ['down', '--json'],
    stack(t, { ' down': { code: 1, stderr: 'no engine' } }),
  )
  const { status, data } = envelopeOf(result, 'down')
  assert.equal(status, 'error')
  assert.match(String(data.message), /no engine/)
})

test('logs --json returns the lines with secrets left out, and never follows', async t => {
  const lines =
    'kovo-1  | ready\nkovo-1  | Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789\n'
  const host = stack(t, { ' logs': { stdout: lines } })
  const result = await run(t, ['logs', '--json'], host)
  const { status, data } = envelopeOf(result, 'logs')
  assert.equal(status, 'ok', result.stdout)
  assert.equal(data.lines[0], 'kovo-1  | ready')
  assert.equal(data.lines.length, 2)
  assert.ok(!result.stdout.includes('abcdefghijklmnop'))
  assert.equal(
    envelopeOf(await run(t, ['logs', '--follow', '--json'], host), 'logs').status,
    'usage',
  )
})

test('status --url --json is an envelope as well', async t => {
  const result = await run(t, ['status', '--url', 'http://127.0.0.1:9', '--json'])
  const { command, status, data } = envelopeOf(result, 'status --url')
  assert.deepEqual([command, status], ['status', 'error'])
  assert.equal(data.health.ok, false)
})

test('down --json that ends on a problem with the volumes still says that a lab runs on', async t => {
  const lab = 'kovo-lab-app-a-0123abcd'
  const host = stack(t, {
    'volume=kovo_kovo_data': { stdout: `${lab}|app-a-web-1\n` },
    '--format {{.Label "com.docker.compose.project"}}': { stdout: `${lab}\n` },
    'ps -q --filter': { stdout: 'c0ffee\n' },
    'stop c0ffee': { code: 1, stderr: 'cannot stop it' },
  })
  // Only a lab this Kovo has a record of is its own to stop.
  mkdirSync(join(host.env.KOVO_HOME, 'labs'))
  const record = { projectId: 'project-1', origin: 'http://web:3000', hostPorts: [] }
  writeFileSync(join(host.env.KOVO_HOME, 'labs', `${lab}.json`), JSON.stringify(record))
  const { status, data } = envelopeOf(await run(t, ['down', '--volumes', '--json'], host), 'down')
  assert.equal(status, 'error')
  assert.match(String(data.message), /data is still in the volume/)
  assert.match(String(data.message), /still runs: .*cannot stop it/)
})

test('an error nobody expected is one error envelope as well', async t => {
  const broken = { ...stack(t), runner: async () => assert.fail('a bug') }
  const { status, data } = envelopeOf(await run(t, ['up', '--json'], broken), 'up')
  assert.equal(status, 'error')
  assert.match(String(data.message), /a bug/)
})
