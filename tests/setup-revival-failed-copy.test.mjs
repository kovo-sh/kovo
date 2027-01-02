// A lab boot that fails while it copies the code into Kovo leaves running containers but no complete copy, and a restore
// never copies. So setup's next lab step must boot that lab again, never restore it and call it done.
// Hermetic: the real boot, lab record and setup decision run over a fake engine and temp dirs.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  LAB_COMPOSE_FILE,
  labBoot,
  labProjectName,
  readLabRecord,
} from '../packages/cli/src/lab-boot.mjs'
import { labLive } from '../packages/cli/src/lab-restore.mjs'
import { labReturn, setupLabTask } from '../packages/cli/src/setup-revival.mjs'
import { initialSetupState } from '../packages/cli/src/setup-state.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const PROJECT_ID = '00000000-0000-4000-8000-0000000000eb'
const STARTED = Date.parse('2026-01-02T00:00:00Z')
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const diskFull = { code: 1, stdout: '', stderr: 'no space left on device' }

/** An app with a finished lab file from before setup started, on an engine where `state.fails(args)` picks what fails. */
function world(t) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-failed-copy-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const [repo, home] = [join(base, 'app-a'), join(base, 'home')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  const file = join(repo, LAB_COMPOSE_FILE)
  writeFileSync(file, 'services:\n  web:\n    image: app-a\n')
  utimesSync(file, STARTED / 1000 - 60, STARTED / 1000 - 60)
  const project = labProjectName(repo)
  const model = {
    name: project,
    services: { web: { image: 'app-a', expose: ['3000'], networks: { default: null } } },
    networks: { default: { name: `${project}_default` } },
  }
  const state = { fails: () => false }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (state.fails(args)) return diskFull
      if (cmd.startsWith('ps -q --filter') || cmd.startsWith('ps -aq --filter'))
        return ok('kovo0001\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  let now = STARTED
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        repo,
        labSource: async () => ({ kind: 'host', path: repo }),
        composeFile: LAB_COMPOSE_FILE,
        service: null,
        port: null,
        engine,
        rpc: async name =>
          name === 'createProject'
            ? { id: PROJECT_ID }
            : name === 'workspaceData'
              ? { projects: [] }
              : { hosts: [] },
        home,
        env: {},
        enableLocalLab: async () => assert.fail('consent already given'),
        onProgress: () => {},
        knownProjectId: null,
      },
    )
  const setup = { ...initialSetupState(STARTED), app: { kind: 'repo', path: repo } }
  /** What setup's next lab step starts, and what the commands it prints lead to. */
  const next = async () => ({
    task: (await setupLabTask(clock, home, setup, repo, { labEngine: () => engine })).kind,
    printed: labReturn(clock, home, setup, now),
  })
  const live = () => labLive(clock, engine, home, repo, async () => true, now + 1_000)
  return { state, boot, next, live, record: () => readLabRecord(home, project) }
}

const BOOT = { task: 'lab_boot', printed: 'boot' }
const RESTORE = { task: 'lab_restore', printed: 'restore' }
const COPY_STEPS = {
  'deleting the old copy': args =>
    args[0] === 'exec' && args[2] === 'rm' && args.at(-1).endsWith(PROJECT_ID),
  'copying the code': args => args[0] === 'cp' && args.at(-1).includes(PROJECT_ID),
}

for (const [step, fails] of Object.entries(COPY_STEPS)) {
  test(`a first boot that fails while ${step} is booted again, not restored`, async t => {
    const w = world(t)
    w.state.fails = fails
    const failed = await w.boot()
    assert.equal(failed.kind, 'failed', JSON.stringify(failed))
    assert.equal(failed.stage, 'register')
    assert.match(failed.hint, /no space left on device/)
    assert.deepEqual(await w.next(), BOOT)
    assert.equal(w.record().projectId, PROJECT_ID, 'the next boot reuses the project')

    w.state.fails = () => false
    const ready = await w.boot()
    assert.equal(ready.kind, 'ready', JSON.stringify(ready))
    assert.deepEqual(
      await w.next(),
      RESTORE,
      'a completed boot is restored, so its seeds do not run again',
    )
  })
}

test('a later boot that fails to copy the code takes back the proof of the earlier one', async t => {
  const w = world(t)
  assert.equal((await w.boot()).kind, 'ready')
  assert.deepEqual(await w.live(), { kind: 'live' })
  w.state.fails = COPY_STEPS['copying the code']
  assert.equal((await w.boot()).kind, 'failed')
  assert.deepEqual(
    await w.live(),
    { kind: 'unrecorded' },
    'the app answers, but Kovo has no copy of its code',
  )
  assert.deepEqual(await w.next(), BOOT)
})
