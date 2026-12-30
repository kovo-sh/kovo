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
import { FAKE_DOCKER } from './helpers/fake-lab-docker.mjs'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const IDENT = { user: 'ana', uid: '1000' }
const LAB = 'kovo-lab-shop-1a2b'
const OTHER_LAB = 'kovo-lab-blog-3c4d'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '') => ({ code: 1, stdout: '', stderr })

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

test('what Kovo added to a lab comes back with its app, and before it', async t => {
  const pc = computer(t)
  await engine.startEngine(pc.ctx, IDENT)
  const service = (name, project, restart, more = {}) => ({
    ...container(`${project === LAB ? 'shop' : 'blog'}-${name}`, project, restart),
    ...{ service: name, ...more },
  })
  // As Docker lists them: the newest first.
  pc.save([
    service('web', LAB, 'unless-stopped'),
    service('emulate', LAB, 'no', { standIn: true }),
    service('supabase-kong', LAB, 'no'),
    service('supabase-buckets', LAB, 'no'),
    service('supabase-db', LAB, 'no'),
    service('kovo-ext', LAB, 'no'),
    service('kovo-egress', LAB, 'no'),
    service('db', LAB, 'no'),
    // Docker does not start anything of this lab, so it stays off as a whole until setup starts it.
    service('web', OTHER_LAB, 'no'),
    service('kovo-egress', OTHER_LAB, 'no'),
  ])
  pc.shutdown()
  const back = ['kovo-egress', 'kovo-ext', 'supabase-db', 'supabase-kong', 'emulate', 'web']
  assert.deepEqual(
    readFileSync(pc.p.labsToStart, 'utf8').trim().split('\n'),
    back.map(name => `shop-${name}`),
  )
  assert.deepEqual(pc.boot().sort(), back.map(name => `shop-${name}`).sort())

  // Docker itself starts an app with the policy `always`, and not its helpers.
  pc.save([service('web', LAB, 'always'), service('kovo-egress', LAB, 'no')])
  pc.shutdown()
  assert.deepEqual(pc.boot(), ['shop-web', 'shop-kovo-egress'])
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

test('the stop script of an older Kovo is written again under a unit that already runs it', async t => {
  const pc = computer(t)
  mkdirSync(dirname(pc.p.unit), { recursive: true })
  writeFileSync(pc.p.unit, '[Service]\nExecStart="old"\n')
  await engine.updateUnit(pc.ctx)
  const [unit, script] = [pc.p.unit, pc.p.labsScript].map(file => readFileSync(file, 'utf8'))
  writeFileSync(pc.p.labsScript, '#!/bin/sh\nexit 0\n')
  pc.calls.length = 0
  await engine.updateUnit(pc.ctx)
  assert.equal(readFileSync(pc.p.labsScript, 'utf8'), script)
  assert.equal(readFileSync(pc.p.unit, 'utf8'), unit)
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
    sandbox: idleSandbox(join(home, '.kovo')),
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
