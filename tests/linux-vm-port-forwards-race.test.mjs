// Several commands publish ports of Kovo's Linux VM at once (the dashboard, each lab). None may lose the forward of another from
// `vm.json`: QEMU refuses to add a forward it has, so every later command failed until the VM restarted.
// Hermetic: a temp home, and a QEMU that is faked here and refuses a forward it already has, as the real one does.
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import test from 'node:test'
import { closeForwards, forwardPort, stopVm } from '../packages/cli/src/runtime/linux-vm.mjs'
import { computer, sleep, started } from './helpers/kovo-vm-computer.mjs'

/** A running VM whose QEMU keeps its forwards in `held`: host port -> guest port. */
async function runningVm(t) {
  const pc = computer(t)
  await started(pc)
  const held = new Map()
  const answer = line => {
    if (line === 'info usernet')
      return [...held]
        .map(
          ([from, to]) => `  TCP[HOST_FORWARD]  12  127.0.0.1 ${from}  10.0.2.15 ${to}  0  0\r\n`,
        )
        .join('')
    const [command, , rule] = line.split(' ')
    const [, host, guest] = /^tcp:127\.0\.0\.1:(\d+)(?:-:(\d+))?$/.exec(rule)
    if (command === 'hostfwd_remove')
      return `host forwarding rule for ${rule} ${held.delete(Number(host)) ? 'removed' : 'not found'}\r\n`
    if (held.has(Number(host))) return `Could not set up host forwarding rule '${rule}'\r\n`
    held.set(Number(host), Number(guest))
    return ''
  }
  const plain = pc.ctx.net.connectUnix
  pc.ctx.net.connectUnix = async path => {
    const stream = await plain(path)
    if (path !== pc.p.qmpSocket) return stream
    const on = {}
    const write = text => {
      const { execute, id, arguments: args } = JSON.parse(text)
      if (execute !== 'human-monitor-command') return stream.write(text)
      const reply = JSON.stringify({ id, return: answer(args['command-line']) })
      setImmediate(() => on.data?.(`${reply}\n`))
    }
    return {
      write,
      destroy: () => stream.destroy(),
      on: (event, cb) => {
        on[event] = cb
        stream.on(event, cb)
      },
    }
  }
  const recorded = () =>
    JSON.parse(readFileSync(pc.p.runState, 'utf8'))
      .forwards.map(f => f.hostPort)
      .sort((a, b) => a - b)
  return { ...pc, held, recorded }
}

const PORTS = [4000, 4001, 4002, 4003]
const publish = (vm, port) => forwardPort(vm.ctx, { hostPort: port, guestPort: port })

test('ports published at the same time are all recorded, and each can be published again', async t => {
  const vm = await runningVm(t)
  for (const result of await Promise.all(PORTS.map(port => publish(vm, port))))
    assert.deepEqual(result, { kind: 'ok' })
  assert.deepEqual(vm.recorded(), PORTS)
  for (const port of PORTS) assert.deepEqual(await publish(vm, port), { kind: 'ok' })
  assert.deepEqual([...vm.held.keys()].sort(), PORTS)
})

test('a forward that QEMU has and the record lacks is taken up again', async t => {
  const vm = await runningVm(t)
  vm.held.set(4000, 4000)
  assert.deepEqual(await publish(vm, 4000), { kind: 'ok' })
  assert.deepEqual(vm.recorded(), [4000])
})

test('a port published while all are given back is either given back too or recorded', async t => {
  const vm = await runningVm(t)
  await publish(vm, 4000)
  const [closed, added] = await Promise.all([closeForwards(vm.ctx), publish(vm, 4001)])
  assert.deepEqual([closed, added], [{ kind: 'ok' }, { kind: 'ok' }])
  assert.deepEqual(vm.recorded(), [...vm.held.keys()])
})

test('a port published while the VM stops leaves no record of the VM that is gone', async t => {
  const vm = await runningVm(t)
  const write = vm.ctx.fs.rename
  // The VM stops right after QEMU took the forward, before that is written down.
  let stop = null
  vm.ctx.fs.rename = async (from, to) => {
    if (to === vm.p.runState && stop === null) {
      stop = stopVm(vm.ctx)
      for (let i = 0; i < 50; i++) await sleep()
    }
    return write(from, to)
  }
  await publish(vm, 4000)
  assert.equal((await stop).kind, 'stopped')
  assert.equal(existsSync(vm.p.runState), false)
  assert.deepEqual(
    readdirSync(vm.p.run).filter(name => name.startsWith('vm')),
    [],
  )
})

test('what a VM that died was reached by is gone before the next one starts', async t => {
  const vm = await runningVm(t)
  await publish(vm, 4000)
  vm.powerOff()
  vm.held.clear()
  const exec = vm.ctx.exec
  let atLaunch = null
  vm.ctx.exec = (cmd, args, opts) => {
    if (cmd === 'qemu') atLaunch = existsSync(vm.p.runState)
    return exec(cmd, args, opts)
  }
  writeFileSync(vm.p.qmpSocket, '')
  await started(vm)
  assert.equal(atLaunch, false)
  assert.deepEqual(vm.recorded(), [])
})
