// Slim agent envelopes: by default `kovo setup --json` and `kovo status --json` say each fact once (the next step, the
// done and pending step names, the step's essentials); `--full` returns every step record. Every agent-facing command's
// envelope is checked for a sentence (> 80 characters) repeated in a second field, and the "go back to your coding
// agent" wording appears only when an agent drives setup. Hermetic: the shared setup harness (fakes, temp home).
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { notifyStopped } from '../packages/cli/src/setup-windows.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { noteKeyLine } from '../packages/cli/src/key-line.mjs'
import { repeatedFacts } from './helpers/envelope-repeats.ts'

const KEY_LINE = '~/.kovo/bin/kovo setup --key-prompt'
// The remote key route's sentence, as an SSH run without a sign-in gives it.
const REMOTE_STEPS =
  'Create a key at https://openrouter.ai/settings/keys, then run this in your own terminal (not through the agent):\n' +
  `  ${KEY_LINE}\nIt asks for the key without showing it and saves it to Kovo. Your agent notices when it is done. ` +
  'Fallback: add export OPENROUTER_API_KEY=<key> to your shell profile, restart the agent from a new shell, and run ' +
  'setup again.'
const SSH = { SSH_CONNECTION: '192.168.1.9 51000 10.0.0.5 22' }

/** The SSH run that stops at `model_key` waiting for the user's key. */
function remoteKeyHarness(t) {
  const h = harness(t)
  h.setup.browserSignIn = async (ctx, home) => {
    noteKeyLine(home, ctx.now())
    const steps = { reason: REMOTE_STEPS, action: REMOTE_STEPS }
    return { kind: 'key_line', remote: true, ...steps, command: KEY_LINE }
  }
  return h
}

test('the repeat check flags a sentence said twice and passes each fact said once', () => {
  const sentence = 'x'.repeat(81)
  assert.deepEqual(
    repeatedFacts({ data: { message: `Why: ${sentence}`, next: { reason: sentence } } }),
    ['data.next.reason repeated in data.message'],
  )
  assert.deepEqual(
    repeatedFacts({ data: { message: sentence }, remediation: [{ message: 'y'.repeat(80) }] }),
    [],
  )
  // Exactly 80 characters is a name or a short command, not a fact.
  const short = 'z'.repeat(80)
  assert.deepEqual(repeatedFacts({ a: short, b: short }), [])
})

test('a long temporary folder is no fact, but a repeated sentence that holds a path in it is', t => {
  const base = mkdtempSync(join(tmpdir(), 'kovo-long-temp-'))
  const before = process.env.TMPDIR
  t.after(() => {
    if (before === undefined) delete process.env.TMPDIR
    else process.env.TMPDIR = before
    rmSync(base, { force: true, recursive: true })
  })
  const target = join(base, 'r'.repeat(150))
  const given = join(base, 'g'.repeat(150))
  mkdirSync(target)
  symlinkSync(target, given)
  process.env.TMPDIR = given
  for (const folder of [given, realpathSync(given)]) {
    const repo = join(folder, 'kovo-setup-flow-abc123', 'repo')
    assert.deepEqual(repeatedFacts({ repo, next: `cd ${repo}` }), [])
    const sentence = `Kovo could not start the app in ${repo}, because its compose file names no service with a port.`
    assert.deepEqual(repeatedFacts({ message: sentence, next: { reason: `Why: ${sentence}` } }), [
      'message repeated in next.reason',
    ])
  }
  // Only the temporary folder is shortened: another long path still counts.
  const other = `/srv/${'o'.repeat(150)}/repo`
  assert.deepEqual(repeatedFacts({ a: other, b: `cd ${other}` }), ['a repeated in b'])
})

test('an SSH setup stopped at the key says each fact once; --full keeps every step record', async t => {
  const h = remoteKeyHarness(t)
  const slim = await h.cli(['setup', '--json'], { env: SSH })
  assert.equal(slim.envelope?.status, 'needs_human')
  assert.equal(slim.code, 0)
  const [said, forAgent] = slim.data.message.split('\n\nAgent: ')
  assert.equal(said, REMOTE_STEPS)
  assert.match(
    forAgent,
    /^the user cannot see the text above .* Else write the text first, and only then run `kovo wait --json`\./,
  )
  assert.equal(
    slim.stdout.split(JSON.stringify(REMOTE_STEPS).slice(1, -1)).length - 1,
    1,
    'the sentence appears once',
  )
  assert.deepEqual(slim.data.next, {
    kind: 'needs_human',
    step: 'model_key',
    command: 'kovo wait --json',
  })
  assert.deepEqual(slim.data.done, ['preflight', 'runtime', 'start'])
  assert.deepEqual(slim.data.pending, ['model_key', 'app', 'lab_boot', 'ready'])
  assert.equal(slim.data.remote, true)
  assert.equal(slim.data.signInUrl, null)
  for (const key of ['steps', 'startedAt', 'runtime', 'signInFailure', 'facts', 'checks'])
    assert.equal(slim.data[key], undefined, `${key} is --full only`)
  const fixes = slim.envelope.remediation.map(fix => fix.message)
  assert.equal(new Set(fixes).size, fixes.length, 'each remediation entry says something new')
  assert.equal(slim.envelope.remediation[0].command, KEY_LINE)

  const full = await h.cli(['setup', '--json', '--full'], { env: SSH })
  assert.equal(full.envelope?.status, 'needs_human')
  const key = full.data.steps.find(rec => rec.step === 'model_key')
  assert.equal(key.reason, REMOTE_STEPS)
  assert.equal(full.data.next.reason, REMOTE_STEPS)
  assert.equal(full.data.steps.length, 7)
  assert.equal(typeof full.data.startedAt, 'string')
})

test('kovo status --json is slim, and kovo status --json --full returns the step records', async t => {
  const h = remoteKeyHarness(t)
  await h.cli(['setup', '--json'], { env: SSH })
  const slim = await h.cli(['status', '--json'], { env: SSH })
  assert.equal(slim.envelope?.status, 'ok')
  assert.deepEqual(slim.data.next, {
    kind: 'needs_human',
    step: 'model_key',
    command: 'kovo wait --json',
  })
  const [said, forAgent] = slim.data.message.split('\n\nAgent: ')
  assert.equal(said, REMOTE_STEPS)
  assert.match(
    forAgent,
    /^the user cannot see the text above .* Else write the text first, and only then run `kovo wait --json`\./,
  )
  assert.equal(slim.data.steps, undefined)
  assert.equal(slim.data.complete, false)
  assert.equal(typeof slim.data.server, 'object', 'status keeps the server pin')

  const full = await h.cli(['status', '--json', '--full'], { env: SSH })
  assert.equal(full.data.steps.length, 7)
  assert.equal(full.data.next.action, REMOTE_STEPS)
})

test('a reused sandbox notice stays in the slim envelope as data.runtimeNotice', async t => {
  const h = harness(t, 'darwin')
  const notice = 'Kovo reused the Colima VM an earlier install left behind; its Kovo data is kept.'
  const reused = { ...h.readyRuntime, reuse: { kind: 'reused', notice } }
  h.setup.runtime = () => ({
    install: async () => reused,
    detect: async () => reused,
    ensureRunning: async () => reused,
  })
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.envelope?.status, 'ok', done.stdout)
  assert.equal(done.data.complete, true)
  assert.equal(done.data.runtimeNotice, notice)
  assert.deepEqual(done.data.next, { kind: 'complete' })
  assert.deepEqual(done.data.pending, [])
})

test('every agent-facing command says each fact once (the harness checks every --json envelope)', async t => {
  const h = harness(t)
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.envelope?.status, 'ok', done.stdout)
  const longLines = [
    'error: '.padEnd(200, 'e'),
    'listen EADDRINUSE: address already in use 0.0.0.0:3000'.repeat(2),
  ]
  const hint =
    'The web service exited before it answered: check the start command and the port in the lab file.'
  const failed = {
    kind: 'failed',
    stage: 'health',
    fixBy: 'compose_file',
    hint,
    services: [{ name: 'web', healthy: false, logTail: longLines }],
    blockedHosts: [],
    baseImageRegistries: [],
  }
  mkdirSync(join(h.repo, '.kovo'), { recursive: true })
  writeFileSync(
    join(h.repo, '.kovo', 'lab.json'),
    JSON.stringify({ vendors: { stripe: { uses: ['other'] } } }),
  )
  const envelopes = {
    status: await h.cli(['status', '--json']),
    'lab boot': await h.cli(['lab', 'boot', '--json', '--repo', h.repo], {
      setup: { labBoot: async () => failed },
    }),
    'lab down': await h.cli(['lab', 'down', '--json', '--repo', h.repo], {
      setup: { labDown: async () => ({ kind: 'removed', removed: ['web'] }) },
    }),
    'lab vendor': await h.cli([
      'lab',
      'vendor',
      'stripe',
      '--use',
      'off',
      '--json',
      '--repo',
      h.repo,
    ]),
    persona: await h.cli(['persona', 'add', '--json', '--handle', 'Bad Handle']),
    uninstall: await h.cli(['uninstall', '--json', '--bogus']),
    scan: await h.cli(['scan', '--json', '--bogus']),
    runs: await h.cli(['runs', 'inspect', '--json', '--bogus']),
  }
  for (const [command, result] of Object.entries(envelopes)) {
    assert.ok(result.envelope, `${command} printed one envelope`)
    assert.deepEqual(repeatedFacts(result.envelope), [], `${command}: ${result.stdout}`)
  }
  assert.equal(envelopes['lab boot'].envelope.status, 'lab_boot_failed')
  assert.equal(envelopes['lab vendor'].envelope.status, 'ok')
})

/** A home whose setup state names the driver, for the Windows resume window's ready toast. */
function homeDrivenBy(t, driver) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-toast-'))
  t.after(() => rmSync(home, { force: true, recursive: true }))
  saveSetupState(home, { ...initialSetupState(0), driver })
  return home
}

test('the Windows ready toast sends the user back to the agent only when an agent drives setup', async t => {
  const toasts = []
  const deps = {
    notify: async (_ctx, title, body) => (toasts.push({ title, body }), { kind: 'toast' }),
  }
  const ctx = { now: () => 0 }
  const ready = { status: 'ok', message: 'Kovo is ready.', data: { complete: true } }
  await notifyStopped(
    ctx,
    deps,
    ready,
    homeDrivenBy(t, { kind: 'agent', since: new Date(0).toISOString() }),
  )
  await notifyStopped(ctx, deps, ready, homeDrivenBy(t, { kind: 'human' }))
  assert.equal(toasts[0].body, 'Go back to your coding agent to continue.')
  assert.doesNotMatch(toasts[1].body, /coding agent/)
  assert.match(toasts[1].body, /`kovo persona add --help`.*`kovo scan`/)
})
