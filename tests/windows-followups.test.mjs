/**
 * What a Windows user reads and what a restored lab runs with: a service name from the tested app is quoted in every printed
 * `kovo lab boot`, a stop where the agent moves next sends the user back to it, the restart question says to save work first,
 * and a restore that writes a key hands the engine a copy that has it. Fakes and temp dirs only: no WSL, Docker or network.
 */
import assert from 'node:assert/strict'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { remoteKeySteps } from '../packages/cli/src/openrouter-auth.mjs'
import { labBootEntry, labOutcome } from '../packages/cli/src/setup-job-report.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { notifyStopped } from '../packages/cli/src/setup-windows.mjs'
import { invariant } from '../scripts/static-invariants/printed-commands-from-argument-lists.mts'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { harness, parkedWindows, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'

const WINDOWS = { platform: 'win32' }
const LINUX = { platform: 'linux' }

// --- Printed commands ---

test('a service name with `&` is quoted in the command of each entry the user can pick', () => {
  const candidates = [
    { service: 'web&hostname', port: 3000 },
    { service: 'web', port: 80 },
  ]
  const commands = ctx =>
    labOutcome({ kind: 'needs_human', reason: 'Which one?', candidates }, {}, ctx).fixes.map(
      f => f.command,
    )
  assert.deepEqual(commands(WINDOWS), [
    `kovo lab boot --json --service '"web&hostname"' --port 3000`,
    'kovo lab boot --json --service web --port 80',
  ])
  assert.equal(commands(LINUX)[0], "kovo lab boot --json --service 'web&hostname' --port 3000")
})

test('`kovo lab boot --plan` prints the same quoted command and refuses a name Compose would refuse', async t => {
  assert.equal(
    labBootEntry({ service: 'web&hostname', port: 3000 }, WINDOWS),
    `kovo lab boot --json --service '"web&hostname"' --port 3000`,
  )
  const { cli } = harness(t, 'win32')
  const plan = service =>
    cli(['lab', 'boot', '--plan', '--service', service, '--port', '3000', '--json'])
  await cli(['setup', '--json', '--skip-model-key', '--app-current'])
  const planned = await plan('web.app')
  assert.equal(planned.envelope.status, 'ok', planned.stdout)
  assert.equal(
    planned.envelope.remediation[0].command,
    labBootEntry({ service: 'web.app', port: 3000 }, WINDOWS),
  )
  assert.equal((await plan('web&hostname')).code, 8)
})

test('the static check reads a command that starts from a constant, also an imported one', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-printed-'))
  try {
    const { violating } = invariant.fixtures
    for (const [rel, text] of Object.entries(violating)) {
      const file = join(root, rel)
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, text)
    }
    const found = invariant.check(createRepoContext(root))
    for (const rel of Object.keys(violating))
      assert.equal(
        found.filter(line => line.startsWith(`${rel}:`)).length,
        1,
        `${rel}\n${found.join('\n')}`,
      )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('the remote key steps put the command on a line of its own', () => {
  const ctx = { ...WINDOWS, env: {}, homedir: '/nowhere', readTextFile: () => '' }
  const lines = remoteKeySteps(ctx).split('\n')
  assert.equal(lines[1], '  & "$HOME\\.kovo\\bin\\kovo.cmd" setup --key-prompt')
  assert.match(lines[2], /^It asks for the key without showing it/)
})

// --- Notifications and the restart ---

test('a stop where the agent moves next notifies that Kovo is running, not that something is wrong', async t => {
  const { cli, home } = harness(t, 'win32')
  await cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
  const shown = async (status, data) => {
    const toasts = []
    const deps = { notify: async (_ctx, title, body, url) => void toasts.push([title, body, url]) }
    await notifyStopped({ now: () => 0 }, deps, { status, message: 'Why it stopped.', data }, home)
    return toasts
  }
  const running = [['Kovo is running', 'Go back to your coding agent to continue.', undefined]]
  assert.deepEqual(await shown('lab_file_needed', { complete: false }), running)
  assert.deepEqual(await shown('ok', { complete: false }), running)
  assert.deepEqual(await shown('ok', {}), running)
  assert.deepEqual(await shown('needs_human', {}), [
    ['Kovo setup needs you', 'Why it stopped.', undefined],
  ])
  assert.deepEqual(await shown('lab_boot_failed', {}), [
    ['Kovo setup stopped', 'Why it stopped.', undefined],
  ])
})

test('the restart question tells the agent and the person at the terminal to save their work first', async t => {
  const h = parkedWindows(t)
  h.setup.browserSignIn = waitingSignIn
  const out = await h.cli(['setup', '--json', '--app-current'])
  assert.ok(
    out.data.message.endsWith(
      'Windows needs to restart to finish Kovo. Save your work in other apps first: Restart now restarts Windows at once. ' +
        'Choose Restart now or Later.',
    ),
    out.data.message,
  )
  const asked = []
  h.setup.ask = async question => (asked.push(question), '2')
  await h.cli(['setup'])
  assert.deepEqual(asked, [
    'Windows needs to restart to finish Kovo. Save your work in other apps first. [1] Restart now  [2] Later\n> ',
  ])
})

// --- The engine's copy after a restore ---

/** A booted lab whose engine reads a copy; `lab.copies` counts them and `lab.answer`, when set, is given instead of one. */
async function copiedLab(t) {
  const copy = mkdtempSync(join(tmpdir(), 'kovo-engine-copy-'))
  t.after(() => rmSync(copy, { recursive: true, force: true }))
  const lab = { copies: 0, answer: null }
  const world = await booted(t, MANIFEST, repo => {
    if (lab.answer !== null) return lab.answer
    lab.copies++
    rmSync(copy, { recursive: true, force: true })
    cpSync(repo, copy, { recursive: true })
    return { kind: 'distro', path: copy }
  })
  assert.equal(lab.copies, 1, 'the boot makes one copy')
  const inCopy = () => readFileSync(join(copy, '.kovo', '.env'), 'utf8')
  const inRepo = () => readFileSync(world.env, 'utf8')
  const dropKey = () =>
    writeFileSync(world.env, inRepo().replace(/^KOVO_SUPABASE_JWT_SECRET=.*\n/m, ''))
  const due = () => readdirSync(join(world.home, 'labs')).some(name => name.endsWith('.copy-due'))
  return Object.assign(lab, world, { inCopy, inRepo, dropKey, due })
}

test('a restore that writes a key gives the engine a copy that has it, once', async t => {
  const lab = await copiedLab(t)
  const old = lab.secret('JWT_SECRET')
  lab.dropKey()
  assert.equal((await lab.restore()).kind, 'ready')
  assert.notEqual(lab.secret('JWT_SECRET'), old)
  assert.equal(lab.inCopy(), lab.inRepo())
  assert.equal(lab.copies, 2)
  assert.equal((await lab.restore()).kind, 'ready')
  assert.equal(lab.copies, 2)
})

test('a restore that writes nothing keeps the copy the engine has', async t => {
  const lab = await copiedLab(t)
  assert.equal((await lab.restore()).kind, 'ready')
  assert.equal(lab.copies, 1)
  assert.equal(lab.due(), false)
})

test('a copy that fails stops the restore before compose runs, and the next restore makes it', async t => {
  const lab = await copiedLab(t)
  lab.dropKey()
  const fix = { title: 'Finish preparing the sandbox', command: 'kovo setup --json' }
  lab.answer = { kind: 'blocked', reason: 'The disk is full.', remediation: [fix] }
  const failed = await lab.restore()
  assert.deepEqual(
    [failed.kind, failed.fixBy, failed.hint],
    ['failed', 'kovo', 'The disk is full.'],
  )
  assert.equal(failed.fixes[0].command, fix.command)
  assert.deepEqual(lab.state.verbs, [])
  // Every key is in place now, so this restore writes nothing itself.
  lab.answer = null
  assert.equal((await lab.restore()).kind, 'ready')
  assert.deepEqual([lab.copies, lab.inCopy(), lab.due()], [2, lab.inRepo(), false])
})

test('a restore refused after it wrote a key leaves the copy due', async t => {
  const lab = await copiedLab(t)
  lab.dropKey()
  lab.write({ ...MANIFEST, vendors: { nobody: { uses: ['x'] } } })
  assert.notEqual((await lab.restore()).kind, 'ready')
  assert.deepEqual([lab.copies, lab.due()], [1, true])
  lab.write(MANIFEST)
  assert.equal((await lab.restore()).kind, 'ready')
  assert.deepEqual([lab.copies, lab.inCopy()], [2, lab.inRepo()])
})

test('the restore job copies the repo into the Kovo distro when the restore asks for it', async t => {
  const h = harness(t, 'win32')
  const task = { kind: 'lab_restore', repo: h.repo }
  let source = null
  const deps = {
    ...h.setup,
    labEngine: () => ({}),
    labRestore: async (_ctx, input) => {
      source = await input.labSource()
      return {
        kind: 'failed',
        stage: 'start',
        fixBy: 'kovo',
        services: [],
        hint: 'stopped here',
        fixes: [],
      }
    },
  }
  const ctx = { platform: 'win32', env: {}, homedir: h.home, now: () => 0 }
  await runJobTask(ctx, h.home, 'lab-app-a', task, deps, 0)
  assert.deepEqual(source, { kind: 'distro', path: '/var/lib/kovo/apps/repo-0123abcd' })
  assert.deepEqual(h.win, [`import:${h.repo}`])
})
