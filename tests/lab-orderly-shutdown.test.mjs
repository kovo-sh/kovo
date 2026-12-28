// When the computer shuts down, the user's systemd ends Kovo's rootless Docker. A lab in it gets the same stop as with
// `kovo down` first, then Kovo, then the engine, and the next start brings the lab back as Docker does without that stop.
// The session manager here is a fake that follows systemd's own rules (systemd.slice(5), systemd.unit(5)) over the unit files Kovo
// writes. It runs their commands for real, against a fake docker program in a temp home: no systemd, Docker or real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { stopLab } from '../packages/cli/src/lab-stop.mjs'
import * as engine from '../packages/cli/src/runtime/linux-engine.mjs'
import { linuxPaths, retireEngine } from '../packages/cli/src/runtime/linux.mjs'

const IDENT = { user: 'ana', uid: '1000' }
const LAB = 'kovo-lab-shop-1a2b'
const OTHER_LAB = 'kovo-lab-blog-3c4d'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '') => ({ code: 1, stdout: '', stderr })

/** The docker program: containers in a JSON file, and every stop in a log. `compose stop` stops a project's services in turn. */
const FAKE_DOCKER = `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync, writeFileSync } = require('node:fs')
const [file, log] = [process.env.FAKE_DOCKER + '/containers.json', process.env.FAKE_DOCKER + '/log']
if (!existsSync(file)) { console.error('Cannot connect to the Docker daemon'); process.exit(1) }
const args = process.argv.slice(2)
const all = JSON.parse(readFileSync(file, 'utf8'))
const project = (args.find(a => a.startsWith('label=')) ?? '').split('=')[2]
if (args[0] === 'ps') {
  const found = all.filter(c => c.running && (project === undefined || c.project === project))
  console.log(found.map(c => (args.includes('-q') ? c.id : c.project)).join('\\n'))
} else if (args[0] === 'inspect') {
  if (!args[2].includes('"unless-stopped"')) throw new Error('unexpected format ' + args[2])
  for (const c of all.filter(c => args.includes(c.id))) console.log(c.restart === 'unless-stopped' ? c.id : '')
} else if (args[0] === 'compose' && args[1] === '-p' && args[3] === 'stop' && args.length === 4) {
  appendFileSync(log, 'orderly stop of ' + args[2] + '\\n')
  // Another lab's stop runs at the same time.
  const now = JSON.parse(readFileSync(file, 'utf8'))
  for (const c of now) if (c.project === args[2]) Object.assign(c, { running: false, byHand: true })
  writeFileSync(file, JSON.stringify(now))
} else if (args[0] === 'start') {
  for (const c of all) if (args.includes(c.id)) Object.assign(c, { running: true, byHand: false })
  writeFileSync(file, JSON.stringify(all))
} else throw new Error('unexpected docker ' + args.join(' '))
`

/** @param {string} text a unit file @param {string} key @returns {string[]} */
const values = (text, key) =>
  text
    .split('\n')
    .filter(line => line.startsWith(`${key}=`))
    .map(line => line.slice(key.length + 1))

function computer(t, { systemd = true } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-shutdown-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = linuxPaths(home, {})
  const [xdg, world] = [join(home, 'xdg'), join(home, 'fake-docker')]
  const file = join(world, 'containers.json')
  for (const dir of [xdg, world, p.bin]) mkdirSync(dir, { recursive: true })
  writeFileSync(p.docker, FAKE_DOCKER, { mode: 0o755 })
  writeFileSync(join(xdg, 'bus'), '')
  writeFileSync(p.manifest, '{}\n')
  const calls = []
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: xdg },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fs: {
      ...fsp,
      access: async path => {
        if (!path.startsWith(home) && !path.startsWith('/sys/fs/cgroup')) throw missing()
        if (path.startsWith(home)) await fsp.access(path)
      },
    },
    exec: async (cmd, args) => {
      calls.push([cmd, ...args].join(' '))
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'loginctl') return systemd ? ok('yes\n') : no('no loginctl')
      if (cmd === 'systemctl') return systemd && !args.includes('is-active') ? ok() : no()
      if (cmd === 'busctl') return ok()
      if (cmd === 'sh' && args[1]?.startsWith('nohup')) return ok('77\n')
      return no()
    },
  }
  const missing = () => Object.assign(new Error('ENOENT'), { code: 'ENOENT' })

  const containers = () => JSON.parse(readFileSync(file, 'utf8'))
  const save = list => writeFileSync(file, JSON.stringify(list))
  const log = line => appendFileSync(join(world, 'log'), `${line}\n`)
  const unitText = name => {
    const path = join(dirname(p.unit), name)
    return existsSync(path) ? readFileSync(path, 'utf8') : null
  }
  /** Run the unit's commands of one kind, as systemd does. */
  const runs = key => {
    for (const value of values(unitText('kovo-docker.service'), key)) {
      const [, program, verb] = /^-?"([^"]+)" (\w+)$/.exec(value)
      const env = { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: xdg, FAKE_DOCKER: world }
      const { stderr } = spawnSync(program, [verb], { env, encoding: 'utf8' })
      assert.ok(!stderr.includes('unexpected'), stderr)
    }
  }
  const stopsAtShutdown = unit =>
    unit === null || !values(unit, 'DefaultDependencies').includes('no')

  return {
    ...{ ctx, p, home, calls, containers, save, unitText, runs },
    /** The user's systemd ends. A container is a scope in the slice the engine names, without dependencies of its own. */
    shutdown() {
      writeFileSync(join(world, 'log'), '')
      const service = unitText('kovo-docker.service')
      const slice = /"--cgroup-parent" "([^"]+)"/.exec(service)?.[1] ?? 'user.slice'
      // The stop of a slice stops its scopes, and nothing orders that after the stop of the service.
      if (stopsAtShutdown(unitText(slice)) || slice.includes('-')) {
        for (const c of containers())
          if (c.running) log(`all processes of ${c.project} end at once`)
        save(containers().map(c => ({ ...c, running: false })))
      }
      runs('ExecStop')
      const left = containers().filter(c => c.running)
      for (const c of left) log(`the engine stops ${c.project}`)
      log('the engine ends')
      save(containers().map(c => ({ ...c, wasRunning: c.running, running: false })))
      return readFileSync(join(world, 'log'), 'utf8').trim().split('\n')
    },
    /** The next start of the computer: dockerd starts what its restart policy says (moby `ShouldRestart`). */
    boot() {
      const again = c => c.restart === 'always' || (c.restart === 'unless-stopped' && !c.byHand)
      save(containers().map(c => ({ ...c, running: again(c) })))
      runs('ExecStartPost')
      return containers()
        .filter(c => c.running)
        .map(c => c.id)
    },
  }
}

const container = (id, project, restart = 'no', running = true) => ({
  ...{ id, project, restart, running, byHand: !running },
})

test('at a shutdown the labs stop in their own order, then Kovo, then the engine', async t => {
  const pc = computer(t)
  await engine.startEngine(pc.ctx, IDENT)
  pc.save([
    container('web', LAB),
    container('db', LAB),
    container('kovo', 'kovo', 'unless-stopped'),
    container('mine', 'not-a-kovo-lab'),
  ])
  assert.deepEqual(pc.shutdown(), [
    `orderly stop of ${LAB}`,
    'the engine stops kovo',
    'the engine stops not-a-kovo-lab',
    'the engine ends',
  ])
})

test('after the restart Docker has the same containers running as without the orderly stop', async t => {
  const pc = computer(t)
  await engine.startEngine(pc.ctx, IDENT)
  pc.save([
    container('web', LAB, 'unless-stopped'),
    container('db', LAB, 'always'),
    container('seed', LAB),
    container('blog', OTHER_LAB, 'unless-stopped', false),
    container('kovo', 'kovo', 'unless-stopped'),
  ])
  pc.shutdown()
  assert.deepEqual(
    pc.boot(),
    ['web', 'db', 'kovo'],
    'the lab the user stopped before stays stopped',
  )
  assert.ok(!existsSync(pc.p.labsToStart), 'it is done once')

  // Nothing of the last shutdown is started when the lab was stopped since.
  pc.save(pc.containers().map(c => ({ ...c, running: false, byHand: true })))
  pc.shutdown()
  assert.deepEqual(pc.boot(), ['db'])
})

test('an engine that no longer answers is left to systemd', async t => {
  const pc = computer(t)
  await engine.startEngine(pc.ctx, IDENT)
  pc.runs('ExecStop')
  pc.runs('ExecStartPost')
  assert.ok(!existsSync(pc.p.labsToStart))
})

test('the unit of an older Kovo is written again while its engine runs, once', async t => {
  const pc = computer(t)
  mkdirSync(dirname(pc.p.unit), { recursive: true })
  writeFileSync(pc.p.unit, '[Service]\nExecStart="old"\n')
  await engine.updateUnit(pc.ctx)
  assert.equal(values(pc.unitText('kovo-docker.service'), 'ExecStop').length, 1)
  assert.ok(existsSync(pc.p.sliceUnit) && existsSync(pc.p.labsScript))
  assert.ok(!pc.calls.some(call => / (stop|start|restart|enable) /.test(call)), pc.calls.join('\n'))
  pc.calls.length = 0
  await engine.updateUnit(pc.ctx)
  assert.deepEqual(pc.calls, [])
})

test('without systemd nothing changes: no unit, no slice', async t => {
  const pc = computer(t, { systemd: false })
  assert.equal((await engine.startEngine(pc.ctx, IDENT)).mode, 'background')
  await engine.updateUnit(pc.ctx)
  assert.ok(!existsSync(dirname(pc.p.unit)) && !existsSync(pc.p.labsScript))
  assert.ok(!pc.calls.some(call => call.includes('--cgroup-parent')))
})

test('an uninstall removes the slice with the unit', async t => {
  const pc = computer(t)
  await engine.startEngine(pc.ctx, IDENT)
  assert.ok(existsSync(pc.p.sliceUnit))
  assert.deepEqual(await retireEngine(pc.ctx), { kind: 'stopped' })
  assert.ok(!existsSync(pc.p.unit) && !existsSync(pc.p.sliceUnit))
})

test('`kovo down` stops a lab in its own order too, then what is not one of its services', async t => {
  const { home } = computer(t)
  const did = []
  const lab = {
    docker: async args => {
      if (args[0] === 'stop') did.push(args.join(' '))
      return ok(args[0] !== 'ps' ? '' : args.at(-1).includes('lab-relay') ? 'relay\n' : 'web\ndb\n')
    },
    compose: async args => {
      did.push(`compose ${args.join(' ')}`)
      return ok()
    },
  }
  const clock = { now: () => Date.now(), sleep: async () => {} }
  assert.deepEqual(await stopLab(clock, lab, home, LAB), { kind: 'stopped' })
  assert.deepEqual(did, [`compose -p ${LAB} stop`, 'stop web db relay'])
})
