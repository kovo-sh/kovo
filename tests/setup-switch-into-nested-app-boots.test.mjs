/**
 * Setup switches to an app whose folder lies inside the folder of the app before, or around it. The lab before then stops as `kovo lab
 * stop` stops one: Docker does not start it by itself any more, whatever its restart policy, so the new lab may start. The user did not
 * stop it on purpose, so choosing the old app again starts it again without a question, with the policy of its lab file.
 * The real setup, stop and check of nested labs run on a fake engine; `labs-in-nested-folders-docker.test.ts` has a real one.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, utimesSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { gitTopLevel } from '../packages/cli/src/app-pick.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { startApart } from '../packages/cli/src/nested-labs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const PROJECT_LABEL = 'label=com.docker.compose.project='
const SETUP = ['setup', '--json', '--skip-model-key', '--app-folder']

/** Setup on an engine that keeps one container for each lab. `policy`: of every lab file. */
function computer(t, policy) {
  const h = harness(t)
  /** @type {Map<string, { id: string, running: boolean, policy: string, missing?: string }>} `missing`: a network Docker lacks */
  const labs = new Map()
  const asked = args => [...labs.values()].filter(({ id }) => args.includes(id))
  const docker = async args => {
    const label = args.find(arg => arg.startsWith(PROJECT_LABEL))
    if (args[0] === 'ps' && label !== undefined) {
      const one = labs.get(label.slice(PROJECT_LABEL.length))
      return ok(one !== undefined && (one.running || args[1] === '-aq') ? `${one.id}\n` : '')
    }
    if (args[0] === 'container' && args[1] === 'inspect')
      return ok(
        asked(args)
          .map(({ id, running, policy: Name, missing }) => {
            const state = { Status: running ? 'running' : 'exited', ExitCode: 137, Error: '' }
            const at = { StartedAt: '2026-12-29T10:00:00Z' }
            const restart = { Name, MaximumRetryCount: 0 }
            const networks = missing === undefined ? {} : { [missing]: { NetworkID: '' } }
            const joins = { mode: 'default', networks }
            return `${JSON.stringify({ id, policy: restart, state: { ...state, ...at }, ...joins })}\n`
          })
          .join(''),
      )
    if (args[0] === 'network' && args[1] === 'connect')
      for (const one of asked(args)) one.missing = args[2]
    if (args[0] === 'network' && args[1] === 'disconnect')
      for (const one of asked(args)) delete one.missing
    if (args[0] === 'update' && args[1] === '--restart')
      for (const one of asked(args)) one.policy = args[2]
    if (args[0] === 'stop') for (const one of asked(args)) one.running = false
    return ok()
  }
  const engine = {
    kovoProject: 'kovo',
    docker,
    compose: async () => ok(),
    sandbox: idleSandbox(h.home),
  }
  /** A boot and a restore, from the check for nested labs to the containers. */
  const start =
    kind =>
    async (ctx, { repo, home }) =>
      startApart(
        ctx,
        { engine, home, repo, otherFolder: kind === 'boot' ? 'start' : 'refuse' },
        ({ reason, fixes }) => ({
          kind: 'failed',
          services: [],
          hint: reason,
          fixes,
          fixBy: 'kovo',
        }),
        async () => {
          const project = labProjectName(repo)
          assert.deepEqual(await beginStart(engine, home, project, repo, LAB_COMPOSE_FILE), {
            kind: 'begun',
          })
          const before = labs.get(project)
          labs.set(project, { id: `web-of-${project}`, policy, ...before, running: true })
          started.push(repo)
          const [origin, projectId] = ['http://web:3000', `project-of-${project}`]
          const restore = {
            ...{
              args: ['-p', project],
              override: '{}',
              service: 'web',
              network: `${project}_default`,
            },
            ...{ alias: 'web', root: repo, composeFile: LAB_COMPOSE_FILE },
          }
          writeLabRecord(home, project, { projectId, origin, restore, hostPorts: [] })
          return {
            ...{ kind: 'ready', origin, projectId, services: [{ name: 'web', healthy: true }] },
            ...{ blockedHosts: [], baseImageRegistries: [], vendors: [], warnings: [] },
            buildHosts: { kind: 'not_built' },
          }
        },
      )
  const started = []
  Object.assign(h.setup, {
    gitTopLevel,
    sandboxUse: async () => ({ project: 'kovo', scans: { kind: 'none' } }),
    labEngine: () => engine,
    resolveChoice: async (_ctx, { path }) => ({ kind: 'resolved', app: { kind: 'folder', path } }),
    labLive: async (_ctx, _engine, _home, repo) =>
      labs.get(labProjectName(repo))?.running ? { kind: 'live' } : { kind: 'down', reason: 'off' },
    labBoot: start('boot'),
    labRestore: start('restore'),
  })
  const app = name => {
    const path = join(h.repo, name)
    mkdirSync(join(path, '.kovo'), { recursive: true })
    const file = join(path, LAB_COMPOSE_FILE)
    writeFileSync(file, 'services: {}\n')
    // Finished before setup began, so setup boots it by itself.
    utimesSync(file, new Date(0), new Date(0))
    return path
  }
  return { ...h, app, started, labOf: path => labs.get(labProjectName(path)) }
}

for (const policy of ['always', 'on-failure', 'unless-stopped'])
  for (const [where, [old, next]] of Object.entries({
    inside: ['shop', 'shop/api'],
    around: ['shop/api', 'shop'],
  }))
    test(`setup switches to an app ${where} the old one, whose lab has the restart policy ${policy}, and back`, async t => {
      const pc = computer(t, policy)
      const [before, after] = [pc.app(old), pc.app(next)]
      const first = await pc.cli([...SETUP, before])
      assert.equal(first.data.complete, true, first.stdout)
      assert.equal(pc.labOf(before).policy, policy)

      const changed = await pc.cli([...SETUP, after])
      assert.ok(!pc.labOf(before).running)
      assert.equal(pc.labOf(before).policy, 'no', 'Docker does not start it by itself')
      assert.ok(changed.stderr.includes(`The lab of ${before} is stopped`), changed.stderr)
      assert.equal(changed.data.complete, true, changed.stdout)
      assert.ok(pc.labOf(after).running)

      const marks = ['stopped-by-user', 'stopped-by-down']
      for (const mark of marks)
        assert.ok(!existsSync(join(pc.home, 'labs', `${labProjectName(before)}.${mark}`)), mark)
      const back = await pc.cli([...SETUP, before])
      assert.equal(back.data.complete, true, back.stdout)
      assert.deepEqual([pc.labOf(before).running, pc.labOf(before).policy], [true, policy])
      assert.deepEqual([pc.labOf(after).running, pc.labOf(after).policy], [false, 'no'])
      assert.deepEqual(pc.started, [before, after, before])
    })
