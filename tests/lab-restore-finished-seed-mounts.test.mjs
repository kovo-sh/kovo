/**
 * Whether a lab that is up mounts the app's folders as this Kovo does it is asked of the containers that a start would make or start
 * again. A seed that runs once per lab data and has finished is none of them: its container stays as it ended.
 * `lab-sees-only-the-app-docker.test.ts` restores such a lab for real.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { mountAppPaths } from '../packages/cli/src/lab-app-mounts.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labLive } from '../packages/cli/src/lab-restore.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const ONCE = { 'sh.kovo.one-shot': 'once' }
const FINISHED = { Status: 'exited', ExitCode: 0 }

/** What Docker prints for this `--format`, of which it knows the parts that are used here. */
const printed = (format, container) =>
  format.replaceAll(
    /\{\{(?:json )?(?:\(index \.Config\.Labels "([^"]+)"\)|\.([\w.]+))\}\}/g,
    (_, label, path) =>
      JSON.stringify(
        label === undefined
          ? path.split('.').reduce((value, key) => value[key], container)
          : container.Config.Labels[label],
      ),
  )

/** A lab that is up: `web` has the whole app folder, and `seed` a folder in it, as an earlier Kovo mounted it. */
function lab(t, { labels = ONCE, State = FINISHED } = {}) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-lab-seed-mounts-')))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const [repo, home] = [join(top, 'app-a'), join(top, 'home')]
  for (const folder of ['data', '.kovo']) mkdirSync(join(repo, folder), { recursive: true })
  const project = labProjectName(repo)
  const bind = (path, Destination) => ({
    Type: 'bind',
    Source: join(repo, path),
    Destination,
    RW: true,
  })
  const container = (service, more, state, ...Mounts) => ({
    Config: { Labels: { 'com.docker.compose.service': service, ...more } },
    ...{ State: state, Mounts },
  })
  const containers = [
    container('web', {}, { Status: 'running', ExitCode: 0 }, bind('', '/app')),
    container('seed', labels, State, bind('data', '/data')),
  ]
  const service = (image, source, target) => ({
    ...{ image, networks: { default: null } },
    volumes: [{ type: 'bind', source, target, bind: {} }],
  })
  const model = {
    name: project,
    services: {
      web: service('a', repo, '/app'),
      seed: { ...service('b', join(repo, 'data'), '/data'), labels },
    },
  }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args =>
      ok(JSON.stringify(args.includes('ps') ? { Service: 'web', State: 'running' } : model)),
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.startsWith('ps -aq --filter')) return ok('web1\nseed1\n')
      if (cmd.startsWith('inspect --type container') && cmd.includes('.Mounts'))
        return ok(containers.map(one => printed(args[4], one)).join('\n'))
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      return ok()
    },
  })
  const override = JSON.stringify({ services: { web: {}, seed: {} } })
  const network = `${project}_default`
  const restore = {
    ...{ args: ['-p', project], override, service: 'web', network, alias: 'web', root: repo },
    composeFile: '.kovo/lab.compose.yml',
  }
  writeLabRecord(home, project, {
    ...{ projectId: '00000000-0000-4000-8000-0000000000eb', origin: 'http://web:3000' },
    ...{ restore, hostPorts: [], database: { kind: 'unknown' } },
  })
  const clock = { now: () => 0, sleep: async () => {}, platform: 'linux' }
  return {
    live: () => labLive(clock, engine, home, repo, async () => true, 0),
    /** Whether a start makes the containers of the last one anew. */
    remade: async () => {
      const mounted = await mountAppPaths(
        engine,
        { lab: async () => ok(), hold: () => {} },
        {
          ...{
            home,
            project,
            model,
            override,
            composeFile: restore.composeFile,
            onDownload: () => {},
          },
          place: { root: repo, hostRoot: repo, platform: 'linux' },
        },
      )
      assert.equal(mounted.kind, 'mounted', mounted.reason)
      return mounted.remade
    },
  }
}

test('a lab whose finished one-time seed has older mounts is up, and a start makes nothing anew for it', async t => {
  const { live, remade } = lab(t)
  assert.deepEqual(await live(), { kind: 'live' })
  assert.equal(await remade(), false)
})

for (const [what, change] of Object.entries({
  'a one-time seed that still runs': { State: { Status: 'running', ExitCode: 0 } },
  'a one-time seed that failed': { State: { Status: 'exited', ExitCode: 1 } },
  'a finished seed that may run again': { labels: { 'sh.kovo.one-shot': 'true' } },
  'a service that ended': { labels: {} },
}))
  test(`older mounts count for ${what}`, async t => {
    const { live, remade } = lab(t, change)
    const { kind, reason } = await live()
    assert.equal(kind, 'down')
    assert.match(reason, /mounts the app's folders in another way/)
    assert.equal(await remade(), true)
  })
