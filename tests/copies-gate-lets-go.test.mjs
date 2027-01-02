/**
 * The lab copy gate lets go of a lab before the `kovo` command changes it (`packages/cli/src/lab-copy-gate.mjs`): the command
 * waits for a gate that is busy, however long that takes, and `kovo lab down` removes the volumes of a lab only after it.
 *
 * The program that asks the gate runs for real against a server of the test, on a clock the test moves. Docker is a fake.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { takeLabOut } from '../packages/cli/src/lab-copy-gate.mjs'
import { labDown } from '../packages/cli/src/lab-down.mjs'
import { writeState } from '../packages/cli/src/stack-files.mjs'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const LAB = 'kovo-lab-app-a-0123abcd'
const GATE_ID = '9a7e'.padEnd(64, '0')

/** A Kovo home that has a gate. */
function homeOf(t) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lets-go-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, 'home')
  mkdirSync(home)
  writeState(home, { kovoImage: 'kovo:here', labCopyGate: true })
  return home
}
const engineOf = (home, docker) => ({
  ...{ docker, compose: async () => ok(), kovoProject: 'kovo' },
  sandbox: idleSandbox(home),
})

/**
 * Loaded before the program: its timers go by a clock that stands still until the test sends a number of seconds. The clock then
 * moves second by second, so that a timer that sets itself anew is due again, and the program says when it is there.
 */
const CLOCK = `
let now = 0
const due = new Set()
globalThis.setTimeout = (run, ms = 0, ...args) => {
  const timer = {
    refresh: () => { timer.at = now + ms; due.add(timer); return timer },
    ref: () => timer, unref: () => timer, hasRef: () => false, close: () => due.delete(timer),
    [Symbol.toPrimitive]: () => 0, run: () => run(...args),
  }
  return timer.refresh()
}
globalThis.clearTimeout = timer => { due.delete(timer) }
Date.now = () => now
process.once('message', async seconds => {
  for (let i = 0; i < seconds; i++) {
    now += 1000
    for (const timer of [...due]) if (timer.at <= now && due.delete(timer)) timer.run()
    await new Promise(resolve => setImmediate(resolve))
  }
  process.send('there', () => process.disconnect())
})
`

/** Runs the program for the gate's container here, against `port`; `started` gets the process. */
async function runProgram(t, home, words, port, started) {
  const clock = join(home, 'clock.mjs')
  writeFileSync(clock, CLOCK)
  const [node, flag, program, request] = words
  assert.deepEqual([node, flag], ['node', '-e'])
  const here = program.replace('127.0.0.1:7070', `127.0.0.1:${port}`)
  assert.notEqual(here, program)
  const { child } = spawnDisposable(t, process.execPath, ['--import', clock, '-e', here, request], {
    stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
  })
  started(child)
  const read = async stream => (await stream.setEncoding('utf8').toArray()).join('')
  const closed = new Promise(resolve => child.once('close', resolve))
  const [stdout, stderr] = await Promise.all([read(child.stdout), read(child.stderr)])
  return { code: await closed, stdout, stderr }
}

test('Kovo waits for a gate that answers after more than five minutes', async t => {
  const home = homeOf(t)
  const child = Promise.withResolvers()
  const bodies = []
  const gate = await listenDisposable(t, async (request, response) => {
    bodies.push(JSON.parse((await request.setEncoding('utf8').toArray()).join('')))
    // As the gate does when the request has its turn.
    response.writeProcessing()
    const asking = await child.promise
    asking.once('message', () => response.end('{"kind":"removed"}'))
    asking.send(20 * 60)
  })
  const calls = []
  const docker = async args => {
    calls.push(args[0])
    if (args[0] === 'ps' && args.includes('-q')) return ok(`${GATE_ID}\n`)
    if (args[0] !== 'exec') return ok('kovo_lab_copies_record\n')
    assert.equal(args[1], GATE_ID)
    return runProgram(t, home, args.slice(2), gate.port, child.resolve)
  }
  assert.deepEqual(await takeLabOut(engineOf(home, docker), home, LAB), { kind: 'done' })
  assert.deepEqual(bodies, [{ kind: 'remove', what: { kind: 'lab', lab: LAB } }])
  assert.equal(calls.includes('stop'), false)
})

test('an answer that breaks off is none: Kovo stops that gate, and starts it again once the lab goes on', async t => {
  const home = homeOf(t)
  const gate = await listenDisposable(t, (_request, response) => {
    response.writeHead(200, { 'content-length': '100' })
    response.write('{"kind":"removed"}', () => response.destroy())
  })
  const steps = []
  let runs = true
  const docker = async args => {
    const cmd = args.join(' ')
    if (cmd.startsWith('ps -q')) return ok(runs ? `${GATE_ID}\n` : '')
    if (cmd.startsWith('ps --no-trunc')) return ok(steps.includes('unpause') ? '' : `web1 ${LAB}\n`)
    if (cmd.startsWith('volume ls -q')) return ok('kovo_lab_copies_record\n')
    if (args[0] === 'exec') return runProgram(t, home, args.slice(2), gate.port, () => {})
    if (!['stop', 'start', 'unpause'].includes(args[0])) return ok()
    steps.push(args[0])
    runs = args[0] === 'start' || (runs && args[0] !== 'stop')
    return ok()
  }
  assert.deepEqual(await takeLabOut(engineOf(home, docker), home, LAB), { kind: 'done' })
  assert.deepEqual(steps, ['stop', 'unpause', 'start'])
})

test('`kovo lab down` while a container of the gate holds a volume of the lab removes it all the same', async t => {
  const home = homeOf(t)
  const lab = { container: ['web1'], volume: [`${LAB}_data`] }
  let holds = true
  const order = []
  const docker = async args => {
    const cmd = args.join(' ')
    if (args[0] === 'exec' && args[1] === GATE_ID) {
      order.push('gate lets go')
      holds = false
      return ok('{"kind":"removed"}')
    }
    if (cmd.startsWith('ps') && cmd.includes('service=lab-copy-gate')) return ok(`${GATE_ID}\n`)
    if (cmd.startsWith('ps -aq') && cmd.includes(`project=${LAB}`))
      return ok(lab.container.join('\n'))
    if (cmd.startsWith('volume ls') && cmd.includes(`project=${LAB}`))
      return ok(lab.volume.join('\n'))
    if (cmd.startsWith('volume ls')) return ok('kovo_lab_copies_record\n')
    if (args[0] === 'rm') {
      order.push('containers')
      lab.container = []
    }
    if (cmd.startsWith('volume rm')) {
      if (holds) return no('remove data: volume is in use - [size]')
      order.push('volumes')
      lab.volume = []
    }
    return ok(args[0] === 'inspect' ? '[]\n' : '')
  }
  const down = await labDown(engineOf(home, docker), home, LAB, 'keep')
  assert.equal(down.kind, 'down', JSON.stringify(down))
  assert.deepEqual(order, ['containers', 'gate lets go', 'volumes'])
  assert.deepEqual(lab, { container: [], volume: [] })
})
