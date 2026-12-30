/**
 * `kovo status` and `kovo setup` with a lab that is off: Kovo asks Docker whether the app's container runs before it asks the app
 * (`labLive` in `packages/cli/src/lab-restore.mjs`). The name of a container that does not run is unknown to Docker's name server, which
 * can take longer to say so than one command may last: that was the wait. A container that runs gets its time to answer, as before.
 * The real commands over a fake Docker and a fake clock.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const bad = stderr => ({ code: 1, stdout: '', stderr })
const ORIGIN = 'http://repo-web:3000'

/** A finished setup with a recorded lab. `docker.web`: how its container is; `answersAt`: when the app begins to answer. */
async function finished(t) {
  const h = harness(t)
  const first = ['setup', '--json', '--runtime', 'native', '--skip-model-key', '--app-current']
  const done = await h.cli(first)
  assert.equal(done.data.complete, true, done.stdout)
  const project = labProjectName(h.repo)
  const restore = {
    ...{ args: ['-p', project], override: '{"services":{}}', service: 'web', alias: 'repo-web' },
    ...{ network: `${project}_default`, root: h.repo, composeFile: '.kovo/lab.compose.yml' },
  }
  mkdirSync(join(h.home, 'labs'), { recursive: true })
  writeFileSync(
    join(h.home, 'labs', `${project}.json`),
    JSON.stringify({ projectId: 'project-1', origin: ORIGIN, restore, hostPorts: [] }),
  )
  recordStart(h.home, project, h.repo, restore.composeFile)
  const docker = { web: 'runs', answersAt: 0, asked: 0, restored: 0 }
  const start = Date.now()
  let now = start
  const answer = (args, { timeoutMs = 0 } = {}) => {
    const line = args.join(' ')
    if (args[0] === 'ps' && line.includes('.service=kovo')) return ok('kovo1\n')
    const asksWhatRuns = args.at(-1) === '{{.ID}} {{.Label "com.docker.compose.service"}}'
    if (args[0] === 'ps' && (asksWhatRuns || line.includes('.service=web'))) {
      if (docker.web === 'nobody knows') return bad('Cannot connect to the Docker daemon')
      if (docker.web !== 'runs') return ok()
      return ok(asksWhatRuns ? 'web1 web\n' : 'web1\n')
    }
    if (args[0] === 'inspect' && line.includes('.NetworkSettings.Networks'))
      return ok(JSON.stringify({ kovo_default: {}, [restore.network]: {} }))
    if (args[0] === 'exec') {
      docker.asked++
      if (docker.web !== 'off' && now - start >= docker.answersAt) return ok('200')
      // The name server says nothing for as long as Kovo asks.
      now += docker.web === 'off' ? timeoutMs : 100
      return bad(docker.web === 'off' ? '' : 'ECONNREFUSED')
    }
    if (args[0] === 'compose' && line.includes(' config ')) return ok('{"services":{"web":{}}}')
    if (['info', '--version', 'compose', 'ps'].includes(args[0]))
      return ok(args[0] === 'ps' ? '' : '29')
    return assert.fail(`Unexpected docker ${line}`)
  }
  const runner = async (cmd, args, options) => {
    if (cmd === 'docker') return answer(args, options)
    if (cmd === 'git') return bad('not a git repository')
    return ok({ id: '1000', uname: 'x86_64' }[cmd] ?? '')
  }
  const labRestore = async () => {
    docker.restored++
    docker.web = 'runs'
    return h.setup.labBoot(
      {},
      {
        repo: h.repo,
        home: h.home,
        labSource: async () => ({ path: h.repo }),
        engine: { docker: () => {} },
      },
    )
  }
  /** One command, and how long it took by the clock. */
  const call = async command => {
    const began = now
    const clock = { now: () => now, sleep: async ms => void (now += ms) }
    const result = await h.cli([command, '--json'], {
      runner,
      ...clock,
      setup: { labLive: undefined, labRestore },
    })
    return { ...result, took: now - began }
  }
  return { ...h, docker, call }
}

test('status says at once that a lab is off, and asks nothing of an app that does not run', async t => {
  const { docker, call } = await finished(t)
  docker.web = 'off'
  const off = await call('status')
  assert.deepEqual(off.data.live, { kind: 'lab_down' }, off.stdout)
  assert.match(off.data.message, /The lab app is not running/)
  assert.deepEqual([docker.asked, off.took], [0, 0])
})

test('setup restores a lab that is off without a wait first', async t => {
  const { docker, call } = await finished(t)
  docker.web = 'off'
  const setup = await call('setup')
  assert.equal(docker.restored, 1, setup.stdout)
  assert.deepEqual([docker.asked, setup.took], [0, 0])
})

test('an app whose container runs but does not answer yet still gets its time', async t => {
  const { docker, call } = await finished(t)
  docker.answersAt = 15_000
  const started = await call('status')
  assert.equal(started.data.complete, true, started.stdout)
  assert.ok(started.took >= 15_000, `it waited ${started.took} ms`)
})

test('when Docker does not say whether the container runs, the app itself is asked', async t => {
  const { docker, call } = await finished(t)
  docker.web = 'nobody knows'
  const status = await call('status')
  assert.equal(status.data.complete, true, status.stdout)
  assert.ok(docker.asked > 0)
})
