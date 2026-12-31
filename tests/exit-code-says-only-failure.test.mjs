/**
 * What a command ends with: 0 unless something failed. `needs_human` and `lab_file_needed` are the normal next step of setup, so a
 * coding agent must not show them as a failed command; only a scan that waits for a person still stops a build. The real CLI runs
 * over the recorded fakes of the setup tests and a loopback server: no Docker, no network outside this computer.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import { AGENT_EXIT_CODES, agentExitCode } from '../packages/cli/src/agent-envelope.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labBoot } from '../packages/cli/src/lab-boot.mjs'
import { textEmit } from '../packages/cli/src/persona-context.mjs'
import { onboardingCommand } from '../packages/cli/src/setup-envelope.mjs'
import {
  decodePayload,
  encodePayload,
  SERVER_FN_MODULES,
  serverFnId,
} from '../packages/cli/src/wire.mjs'
import * as contract from '../src/shared/agent-contract/index.ts'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const ROOT = join(import.meta.dirname, '..')
const text = file => readFileSync(join(ROOT, file), 'utf8')

/** Every status, and whether it is a failure. A new status fails this file until somebody chooses its code here. */
const CODES = {
  ok: 0,
  needs_human: 0,
  lab_file_needed: 0,
  error: 1,
  findings_or_reproduced: 2,
  env_missing: 4,
  lab_boot_failed: 5,
  budget_or_timeout: 6,
  inconclusive: 7,
  usage: 8,
  interrupted: 9,
  rate_limited: 11,
}
const SETUP_AND_DAILY = [
  ...[
    'setup',
    'status',
    'wait',
    'up',
    'down',
    'upgrade',
    'uninstall',
    'doctor',
    'login',
    'logs',
    'guide',
  ],
  ...['boot', 'stop', 'down', 'logs', 'mail', 'vendor', 'address'].map(sub => `lab ${sub}`),
  ...['add', 'list', 'remove', 'test', 'subscribe'].map(sub => `persona ${sub}`),
  ...['confirm', 'show', 'clear'].map(sub => `target ${sub}`),
]
const RUNS = [
  'scan',
  ...['list', 'inspect', 'export', 'approvals', 'approve', 'deny'].map(sub => `runs ${sub}`),
  ...['stop', 'pause', 'resume', 'budget'].map(sub => `runs ${sub}`),
]
const expected = (command, status) => {
  if (status === 'needs_human' && RUNS.includes(command)) return 3
  return status === 'findings_or_reproduced' && command === 'wait' ? 0 : CODES[status]
}

test('every status has chosen its code, and the CLI and the contract of the envelope agree', () => {
  assert.deepEqual({ ...AGENT_EXIT_CODES }, CODES)
  assert.deepEqual({ ...contract.AGENT_EXIT_CODES }, CODES)
  for (const command of [...SETUP_AND_DAILY, ...RUNS])
    for (const status of Object.keys(CODES)) {
      const code = expected(command, status)
      assert.equal(agentExitCode(command, status), code, `${command}: ${status}`)
      assert.equal(contract.exitCodeFor(command, status), code, `${command}: ${status}`)
    }
})

test('every command of the CLI is one of those above', async t => {
  const { cli } = harness(t)
  const main = (await cli(['--help'])).stdout
  const commands = [...main.matchAll(/^ {2}([a-z]+) {2,}/gm)].map(m => m[1])
  const covered = new Set([...SETUP_AND_DAILY, ...RUNS].map(command => command.split(' ')[0]))
  assert.deepEqual(
    commands.filter(command => !covered.has(command)),
    // An MCP server: it ends with its connection and has no answer of its own.
    ['mcp'],
  )
})

test('every command ends with the code its envelope names, with --json and without', async () => {
  for (const command of [...SETUP_AND_DAILY, ...RUNS])
    for (const status of Object.keys(CODES)) {
      let out = ''
      const ctx = {
        ...{ env: {}, homedir: '/nonexistent-kovo-home', platform: 'linux', now: () => 0 },
        ...{
          write: chunk => (out += chunk),
          out: () => {},
          err: () => {},
          labNews: [],
          namedEnds: [],
        },
      }
      const what = `${command}: ${status}`
      const answer = json => onboardingCommand(ctx, { json }, command, emit => emit(status, 'x'))
      assert.equal(await answer(true), expected(command, status), what)
      const envelope = contract.parseAgentEnvelope(JSON.parse(out))
      assert.deepEqual([envelope.status, envelope.exitCode], [status, expected(command, status)])
      assert.equal(await answer(false), expected(command, status), what)
      if (command.startsWith('persona '))
        assert.equal(textEmit(ctx)(status, 'x'), expected(command, status), what)
    }
})

test('one place decides: no other file of the CLI reads the table or writes a code into an answer', () => {
  const files = readdirSync(join(ROOT, 'packages/cli/src'), { recursive: true, encoding: 'utf8' })
    .filter(file => file.endsWith('.mjs') && file !== 'agent-envelope.mjs')
    .map(file => [file, text(join('packages/cli/src', file))])
  const having = needle =>
    files.filter(([, source]) => source.includes(needle)).map(([file]) => file)
  assert.deepEqual(having('AGENT_EXIT_CODES'), [])
  const answers = having('schemaVersion: AGENT_SCHEMA_VERSION')
  assert.ok(answers.includes('setup-envelope.mjs') && answers.length > 3, answers.join())
  for (const [file, source] of files.filter(([name]) => answers.includes(name)))
    for (const [, body] of source.matchAll(/schemaVersion: AGENT_SCHEMA_VERSION([^]*?)telemetry/g))
      assert.match(body, /\bexitCode: agentExitCode\(|\bexitCode,/, file)
})

test('the guide and the skill name the codes the CLI ends with', () => {
  const rows = file =>
    [...text(file).matchAll(/^\| `(\d+)` +\| `(\w+)` +\|/gm)].map(m => [m[2], Number(m[1])])
  const guide = rows('docs/llms-install/guide.md')
  assert.deepEqual(
    guide.filter(([, code]) => code === 0).map(([status]) => status),
    ['ok', 'needs_human', 'lab_file_needed'],
  )
  for (const [status, code] of guide) assert.equal(code, CODES[status], status)
  const skill = rows('docs/agent/SKILL.md')
  const all = [...Object.entries(CODES), ['needs_human', expected('scan', 'needs_human')]]
  assert.deepEqual(skill.map(String).sort(), all.map(String).sort())
  for (const file of ['docs/llms-install/guide.md', 'docs/agent/SKILL.md'])
    assert.match(
      text(file).replace(/\s+/g, ' '),
      /exit code other than `?0`? means that something failed/,
    )
})

const VENDORS = {
  kind: 'vendor_choice',
  reason: 'Kovo needs the user choice for stripe.',
  questions: [
    {
      ...{ vendor: 'stripe', question: 'Use the fake?', lacks: [], recommended: 'fake' },
      options: [{ use: 'fake', text: 'fake', command: 'kovo lab vendor stripe --use fake --json' }],
    },
  ],
}
/** Every answer of a whole setup, from the first call to `ready`: the call, what the fakes do during it, and its status. */
const WALK = [
  ['the model key', ['setup'], { browserSignIn: waitingSignIn }, 'needs_human'],
  ['still waiting', ['status'], {}, 'ok'],
  ['which app', ['setup'], {}, 'needs_human'],
  ['no lab file', ['setup', '--app-current'], { labBoot }, 'lab_file_needed'],
  ['no lab file', ['lab', 'boot'], { labBoot }, 'lab_file_needed'],
  ['a vendor question', ['lab', 'boot'], { labBoot: async () => VENDORS }, 'needs_human'],
  ['its answer', ['lab', 'vendor', 'stripe', '--use', 'fake'], {}, 'ok'],
  ['the boot', ['lab', 'boot'], {}, 'ok'],
  ['ready', ['setup'], {}, 'ok'],
  ['afterwards', ['status'], {}, 'ok'],
]

/** An app whose lab talks to Stripe; its lab file is not written yet. */
function shop(t) {
  const h = harness(t)
  mkdirSync(join(h.repo, '.kovo'))
  const vendors = { stripe: { uses: ['other'] } }
  writeFileSync(join(h.repo, '.kovo', 'lab.json'), JSON.stringify({ vendors }))
  return h
}

test('a whole setup ends no command with another code than 0', async t => {
  const h = shop(t)
  const seen = []
  for (const [what, args, setup] of WALK) {
    const { code, envelope } = await h.cli([...args, '--json'], { setup })
    seen.push([what, envelope.status, code])
    t.diagnostic(`${what}: kovo ${args.join(' ')} --json -> ${envelope.status}, exit code ${code}`)
  }
  assert.deepEqual(
    seen,
    WALK.map(([what, , , status]) => [what, status, 0]),
  )
  assert.equal((await h.cli(['setup', '--json'])).data.complete, true)
})

test('nor does it without --json', async t => {
  const h = shop(t)
  // No terminal: setup asks nothing and does not wait.
  h.setup.interactive = false
  for (const [what, args, setup] of WALK)
    assert.equal((await h.cli(args, { setup })).code, 0, `${what}: kovo ${args.join(' ')}`)
})

test('what fails still ends with its code: a lab that does not start, a wrong option', async t => {
  const h = harness(t)
  const failed = async () => ({
    ...{ kind: 'failed', stage: 'start', fixBy: 'compose_file', hint: 'web exited (1)', fixes: [] },
    ...{ services: [], blockedHosts: [], baseImageRegistries: [], credentialChecks: [] },
    buildHosts: { kind: 'not_built' },
  })
  for (const json of [['--json'], []]) {
    const boot = await h.cli(['lab', 'boot', '--repo', h.repo, ...json], {
      setup: { labBoot: failed, interactive: false },
    })
    assert.equal(boot.code, 5, boot.stdout + boot.stderr)
  }
  const wrong = await h.cli(['setup', '--no-such', '--json'])
  assert.deepEqual([wrong.envelope.status, wrong.code], ['usage', 8])
  const twoRestarts = await h.cli(['setup', '--restart-now', '--restart-later'])
  assert.equal(twoRestarts.code, 8, twoRestarts.stderr)
})

/** A Kovo server with one run that has ended with a verified finding, or waits for the user. */
async function scanServer(t, status) {
  const id = '22222222-2222-4222-8222-222222222222'
  const kovo = { tierSection: 'confirmed', findingId: 'f1', effectiveSeverity: 'high' }
  const sarif = { version: '2.1.0', runs: [{ results: [{ properties: { kovo } }] }] }
  const answers = {
    workspaceData: { recentRuns: [] },
    createProject: { id: '11111111-1111-4111-8111-111111111111' },
    projectData: { assets: [] },
    createRun: { id },
    runData: { run: { id, status, phase: 'testing' }, findings: [] },
    exportSarifAction: { filename: 'kovo.sarif', content: JSON.stringify(sarif) },
  }
  const byId = new Map(Object.keys(SERVER_FN_MODULES).map(name => [serverFnId(name), name]))
  const server = createServer(async (req, res) => {
    const chunks = await req.toArray()
    const url = new URL(req.url, 'http://x')
    const name = byId.get(url.pathname.split('/').at(-1))
    const raw =
      req.method === 'GET' ? url.searchParams.get('payload') : Buffer.concat(chunks).toString()
    // Only a server function's payload has the RPC form: the request for a dashboard link is plain JSON.
    if (raw && name !== undefined) decodePayload(JSON.parse(raw))
    if (!Object.hasOwn(answers, name)) return res.writeHead(404).end('{}')
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(encodePayload({ result: answers[name] }).t))
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  t.after(() => (server.closeAllConnections(), new Promise(done => server.close(done))))
  return `http://127.0.0.1:${server.address().port}`
}

test('a scan stops a build as before: findings 2, a run or a live app that waits for a person 3', async t => {
  const { home, repo } = harness(t)
  const cli = async args => {
    let stdout = ''
    const code = await runCli(args, {
      ...{ env: { KOVO_HOME: home }, homedir: join(home, '..'), cwd: repo, platform: 'linux' },
      ...{ pollMs: 1, sleep: async () => {}, stdout: s => (stdout += s), stderr: () => {} },
      runner: async () => ({ code: 127, stdout: '', stderr: '' }),
    })
    if (!args.includes('--json')) return [null, code]
    const envelope = contract.parseAgentEnvelope(JSON.parse(stdout))
    assert.equal(envelope.exitCode, code)
    return [envelope.status, code]
  }
  const scan = (url, origin, json) =>
    cli(['scan', '--url', url, '--token', 'a'.repeat(64), '--origin', origin, ...json])
  const [found, paused] = [await scanServer(t, 'complete'), await scanServer(t, 'budget_paused')]
  const app = 'https://staging.app-a.test'
  assert.deepEqual(await scan(found, app, ['--json']), ['needs_human', 3])
  assert.deepEqual(await scan(found, app, []), [null, 3])
  const confirm = ['--environment', 'staging', '--owner-confirmed', '--approvals', 'review']
  assert.deepEqual(await cli(['target', 'confirm', app, ...confirm]), [null, 0])
  assert.deepEqual(await scan(found, app, ['--json']), ['findings_or_reproduced', 2])
  assert.deepEqual(await scan(found, app, []), [null, 2])
  // The same scan, told by a wait: it has gone well.
  const wait = [
    'wait',
    '22222222-2222-4222-8222-222222222222',
    '--url',
    found,
    '--token',
    'a'.repeat(64),
  ]
  assert.deepEqual(await cli([...wait, '--json']), ['findings_or_reproduced', 0])
  assert.deepEqual(await cli(wait), [null, 0])
  assert.deepEqual(await scan(paused, app, ['--json']), ['needs_human', 3])
  assert.deepEqual(await scan(paused, app, []), [null, 3])
})
