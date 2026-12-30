// Windows lab polish: a setup poll of a lab reboot under way never re-copies the repo into the distro, a lab failure
// the resume window shows stays for the agent to read, and `--repo` in remediation is quoted for the user's shell.
// Hermetic: the shared setup harness (fake runtime, inline jobs, temp home); no WSL, Docker or network.
import assert from 'node:assert/strict'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'

import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { labCommand } from '../packages/cli/src/lab-repo.mjs'
import { keyPromptCommand } from '../packages/cli/src/openrouter-auth.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { userShellQuote } from '../packages/cli/src/user-command.mjs'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'

const DISTRO_ROOT = '/var/lib/kovo/apps/repo-0123abcd'

test('setup polling a lab reboot after `kovo lab down` copies the repo into the distro once, not on every poll', async t => {
  const h = harness(t, 'win32')
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.code, 0, JSON.stringify(done.data))
  // `kovo lab down` removed the lab: setup boots it again, and that boot is still building.
  h.setup.labLive = async () => ({ kind: 'unrecorded' })
  const task = {
    kind: 'lab_boot',
    repo: h.repo,
    source: { kind: 'distro', path: DISTRO_ROOT },
    composeFile: '.kovo/lab.compose.yml',
    service: null,
    port: null,
    projectId: 'project-1',
  }
  const progress = { label: 'building web', step: 3, total: 7 }
  const record = {
    schema: JOB_SCHEMA,
    kind: 'running',
    pid: process.pid,
    // As every real record: without it a job counts as alive only if it began after this boot, by the clock of the poll. The
    // fake clock below runs minutes ahead, which on a computer that just started is before the boot.
    identity: identityOf(process.pid),
    task,
    startedAt: Date.now(),
    progress,
  }
  publishJob(h.home, labJobName(h.repo), record)
  h.win.length = 0
  let clock = Date.now()
  for (let poll = 0; poll < 5; poll++) {
    const out = await h.cli(['setup', '--json'], {
      now: () => (clock += 5_000),
      sleep: async () => {},
    })
    assert.equal(out.envelope?.status, 'ok', JSON.stringify(out.data))
    assert.deepEqual(out.data.next, {
      kind: 'running',
      step: 'lab_boot',
      command: 'kovo setup --json',
    })
    assert.deepEqual(out.data.job.progress, progress)
  }
  assert.deepEqual(
    h.win.filter(entry => entry.startsWith('import:')),
    [],
    'a poll must not delete and re-copy the repo under the running build',
  )
})

test('a lab failure the resume window shows stays for the agent: its next `kovo lab boot` reports it, then boots again', async t => {
  const h = harness(t, 'win32')
  let boots = 0
  h.setup.labBoot = async () => {
    boots += 1
    return { kind: 'error', reason: `the web container exited (boot ${boots})` }
  }
  // An agent has driven this setup.
  await h.cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
  const window = await h.cli(['setup', '--skip-model-key', '--app-current'], {
    env: { KOVO_SETUP_WINDOW: '1' },
  })
  assert.equal(window.code, 5, window.stderr)
  assert.equal(boots, 1)
  assert.equal(
    readJob(h.home, labJobName(h.repo))?.kind,
    'finished',
    'the window leaves the failure in the job record',
  )

  const read = await h.cli(['lab', 'boot', '--json'])
  assert.equal(read.envelope?.status, 'lab_boot_failed', JSON.stringify(read.data))
  assert.match(read.data.message, /boot 1/)
  assert.equal(boots, 1, 'reading the failure must not start a second boot')
  assert.equal(readJob(h.home, labJobName(h.repo)), null, 'the agent consumes the failure it read')

  const retry = await h.cli(['lab', 'boot', '--json'])
  assert.equal(retry.envelope?.status, 'lab_boot_failed', JSON.stringify(retry.data))
  assert.match(retry.data.message, /boot 2/)
  assert.equal(boots, 2)
})

test('the agent reads a failure the window showed through `kovo setup --json` too', async t => {
  const h = harness(t, 'win32')
  let boots = 0
  h.setup.labBoot = async () => {
    boots += 1
    return { kind: 'error', reason: `the web container exited (boot ${boots})` }
  }
  // An agent has driven this setup.
  await h.cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
  await h.cli(['setup', '--skip-model-key', '--app-current'], { env: { KOVO_SETUP_WINDOW: '1' } })
  const read = await h.cli(['setup', '--json'])
  assert.equal(read.envelope?.status, 'lab_boot_failed', JSON.stringify(read.data))
  assert.match(read.data.message, /boot 1/)
  assert.equal(boots, 1)
})

test('a ready lab is consumed by the window: the agent never reads a stale ready result', async t => {
  const h = harness(t, 'win32')
  const window = await h.cli(['setup', '--skip-model-key', '--app-current'], {
    env: { KOVO_SETUP_WINDOW: '1' },
  })
  assert.equal(window.code, 0, window.stderr)
  assert.equal(readJob(h.home, labJobName(h.repo)), null)
})

test('`--repo` in lab remediation is quoted for PowerShell on Windows and for POSIX shells elsewhere', () => {
  const windows = {
    kind: 'cwd',
    repo: "C:\\Users\\a\\it's app",
    selectedRepo: null,
    platform: 'win32',
    labFile: null,
  }
  assert.equal(
    labCommand(windows, 'kovo lab boot --json'),
    "kovo lab boot --repo '\"C:\\Users\\a\\it''s app\"' --json",
  )
  const plainWindows = { ...windows, repo: 'C:\\Users\\a\\app' }
  assert.equal(
    labCommand(plainWindows, 'kovo lab down --json'),
    'kovo lab down --repo C:\\Users\\a\\app --json',
  )
  const posix = { ...windows, repo: "/home/a/it's app", platform: 'linux' }
  assert.equal(
    labCommand(posix, 'kovo lab boot --json'),
    "kovo lab boot --repo '/home/a/it'\\''s app' --json",
  )
  assert.equal(
    labCommand({ ...plainWindows, labFile: ".kovo\\it's.yml" }, 'kovo lab boot --json'),
    "kovo lab boot --repo C:\\Users\\a\\app --compose-file '\".kovo\\it''s.yml\"' --json",
  )
  // The same shell the key prompt line is shaped for.
  const ctx = { env: {}, homedir: '/nowhere', platform: 'win32', readTextFile: () => '' }
  assert.match(keyPromptCommand(ctx), /^& "\$HOME/)
  assert.equal(userShellQuote(ctx, "it's"), `'"it''s"'`)
})

test('a Windows `kovo lab boot` for a repo other than the setup app keeps a PowerShell-quoted --repo', async t => {
  const h = harness(t, 'win32')
  const other = join(h.repo, '..', "it's other")
  mkdirSync(other)
  h.setup.labBoot = async () => ({ kind: 'error', reason: 'the web container exited' })
  h.setup.gitTopLevel = async () => null
  const out = await h.cli(['lab', 'boot', '--json', '--repo', other])
  assert.equal(out.envelope?.status, 'lab_boot_failed', JSON.stringify(out.data))
  const commands = out.envelope.remediation.map(r => r.command).filter(Boolean)
  assert.ok(commands.length > 0)
  for (const command of commands)
    assert.ok(command.includes(`--repo '"${other.replace(/'/g, "''")}"'`), command)
})
