/**
 * `kovo setup` after an update, while Kovo's VM on Linux runs with a healthy server and nothing forwards the port of the dashboard from
 * this computer: another program had it when the VM started again. The call only looks, and leaves the question to its background job,
 * which forwards the port first. The real CLI runs on the stand-in VM of `kovo-machines.mjs`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { writeState } from '../packages/cli/src/stack.mjs'
import { DEFAULT_KOVO_IMAGE } from '../packages/cli/src/version.mjs'
import { ok, SYSTEMS } from './helpers/kovo-machines.mjs'

const { make, skip } = SYSTEMS.Linux
const TOKEN = 'c'.repeat(64)
const URL_ = 'http://127.0.0.1:8000'
const startedAt = '2027-01-01T00:00:00Z'

/** An updated CLI; the older server runs in the VM, and answers on this computer only while QEMU forwards its port. */
async function updatedVm(t, runJob = async () => {}) {
  const pc = make(t)
  const { world, home, homedir } = pc
  await world.ready()
  writeState(home, {
    ...{ tag: 'v0.0.7-rc.3', port: 8000, bind: '127.0.0.1', project: 'kovo' },
    server: {
      pinned: { kind: 'release', tag: 'v0.0.7-rc.3' },
      running: { kind: 'labeled', version: 'v0.0.7-rc.3', revision: 'a7af711'.padEnd(40, '0') },
    },
  })
  writeSession(home, { url: URL_, origin: URL_, token: TOKEN })
  // The stand-in QEMU also lists a port that it refused; Kovo writes down only the forwards that QEMU made.
  const forwards = () => JSON.parse(readFileSync(vmPaths(homedir).runState, 'utf8')).forwards
  Object.defineProperty(world, 'healthy', {
    get: () => world.on && forwards().some(({ hostPort }) => hostPort === 8000),
  })
  const { runner } = world
  world.runner = async (cmd, args, options) => {
    const line = args.join(' ')
    if (world.on && line.includes('docker')) {
      // The container of the server is there, and starts with the VM (`restart: unless-stopped`).
      if (line.includes('/data/local-session')) return ok(TOKEN)
      if (/ ps .*service=kovo/.test(line)) return ok('kovoid\n')
      if (line.includes('{{json .State}}')) {
        const Health = { Status: 'healthy' }
        return ok(
          JSON.stringify({ Running: true, Restarting: false, StartedAt: startedAt, Health }),
        )
      }
      if (line.includes('container inspect') && line.includes('kovoid')) {
        const Labels = {
          'com.docker.compose.project': 'kovo',
          'com.docker.compose.service': 'kovo',
          'com.docker.compose.project.working_dir': home,
        }
        return ok(
          JSON.stringify({
            ...{ Id: 'kovoid', Name: '/kovo-kovo-1', Image: 'sha256:old', Ref: DEFAULT_KOVO_IMAGE },
            ...{ Labels, Created: startedAt, StartedAt: startedAt, Restarts: 0, Restarting: false },
            ...{ Running: true, Mounts: [], Networks: {} },
          }),
        )
      }
    }
    return runner(cmd, args, options)
  }

  // This computer restarts, and another program has port 8000 by the time Kovo's VM starts again.
  process.kill(Number(readFileSync(vmPaths(homedir).pidfile, 'utf8')), 'SIGKILL')
  while (world.on) await new Promise(resolve => setTimeout(resolve, 5))
  world.takePort(8000)
  const up = await pc.cli('up', '--json')
  assert.match(up.said, /could not publish its dashboard port/)
  assert.deepEqual([world.on, forwards()], [true, []], 'the VM runs, without the port')
  // The user does what that says: they free the port, and run setup again.
  world.freePort(8000)
  world.did.length = 0

  const spawned = []
  world.setup = {
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      spawned.push(name)
      await runJob(ctx, home, name, task, deps, startedAt)
      const { now } = Date
      t.mock.method(Date, 'now', () => now() + 60_000)
      return process.pid
    },
  }
  return { ...pc, spawned }
}

test('no scan is open: kovo setup goes on with the update', { skip }, async t => {
  const pc = await updatedVm(t)
  const { said } = await pc.cli('setup', '--json')
  assert.deepEqual(pc.spawned, ['start'], said)
})

for (const env of [{}, { KOVO_PORT: '8001' }])
  test(
    `a scan is at work: kovo setup names it, and its server stays as it is (${JSON.stringify(env)})`,
    { skip },
    async t => {
      const pc = await updatedVm(t, runJobTask)
      pc.world.runs = [{ id: 'run-7', status: 'running', sendsRequests: true }]
      const { envelope, said } = await pc.cliIn(env, 'setup', '--json')
      assert.match(said, /a scan is at work on it \(run-7\)/)
      assert.match(envelope.data.overview, /> Starting Kovo +waits for you/)
      assert.equal(envelope.data.next?.step, 'start')
      assert.deepEqual(pc.spawned, ['start'])
      assert.ok(!pc.world.did.some(what => /server|started/.test(what)), pc.world.did.join(', '))
    },
  )
