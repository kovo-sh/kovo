/**
 * The computers of `lab-computer.mjs` where Kovo can leave its Docker for another one: on Linux between its VM and native Docker, and on a
 * Mac from its own machine to the user's Docker Desktop.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { macPaths } from '../../packages/cli/src/runtime/macos-host.mjs'
import { chooseLinuxRuntime, runtimeChoiceDeps } from '../../packages/cli/src/setup-runtime.mjs'
import { loadSetupState, saveSetupState } from '../../packages/cli/src/setup-state.mjs'
import { recordStartedStack } from '../../packages/cli/src/stack-fingerprint.mjs'
import { createContext } from '../../packages/cli/src/util.mjs'
import { dockerIn, put, SYSTEMS } from './kovo-machines.mjs'
import { labComputer } from './lab-computer.mjs'
import { dockerOf } from './lab-docker.mjs'

export const contextOf = (pc, runner = pc.world.runner) =>
  createContext({
    env: { PATH: join(pc.homedir, 'no-programs') },
    ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: () => delay(5) },
    ...{ runner, stdout: () => {}, stderr: () => {} },
  })

/** Kovo runs in the user's Docker, `native`, and Kovo's own VM is there too. Both can have the labs. */
export async function twoDockers(t) {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  const native = dockerOf(join(pc.homedir, 'native'), 'native-')
  const projects = [pc.deskProject, pc.shopProject]
  for (const project of projects) {
    native.up(project)
    pc.labs.remove(project)
  }
  pc.world.system = { containers: new Map(), did: [] }
  const plain = dockerIn(pc.world.system)
  const { runner } = pc.world
  const both = async (cmd, args, options) => {
    if (cmd === 'uname') return { code: 0, stdout: 'x86_64\n', stderr: '' }
    if (cmd !== 'docker') return runner(cmd, args, options)
    const words = args[0] === '--host' ? args.slice(2) : args
    if (!words.some(word => projects.some(project => word.includes(project)))) return plain(words)
    return words[0] === 'compose' ? native.engine.compose(words) : native.engine.docker(words)
  }
  const state = loadSetupState(pc.home, 0)
  saveSetupState(pc.home, { ...state, runtime: { setting: 'native', engine: 'native' } })
  recordStartedStack(pc.home, { fingerprint: null, engine: 'docker', host: null })
  const deps = { ...runtimeChoiceDeps, probeKvm: async () => ({ kind: 'kvm' }) }
  const change = async to => {
    const ctx = contextOf(pc, both)
    const { note } = await chooseLinuxRuntime(
      ctx,
      { runtime: to },
      deps,
      pc.home,
      loadSetupState(pc.home, 0),
    )
    assert.equal(loadSetupState(pc.home, 0).runtime.engine, to)
    return { note, news: ctx.labNews }
  }
  return { ...pc, native, projects, change }
}

/**
 * Kovo runs in its own machine now. What is returned: once it has left that machine, it is back there, and `kovo up` starts it.
 * @returns {() => Promise<any>}
 */
export function backInMachine(pc) {
  const state = loadSetupState(pc.home, 0)
  const engine = { linux: 'kovo-vm', darwin: 'Kovo Colima profile', win32: 'wsl-kovo' }[pc.platform]
  return () => {
    saveSetupState(pc.home, state)
    recordStartedStack(pc.home, { fingerprint: null, engine, host: null })
    return pc.cli('up', '--no-wait', '--json')
  }
}

/** A Mac where Kovo ran in its own machine, and where Docker Desktop answers. */
export async function withDesktop(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  recordStartedStack(pc.home, { fingerprint: null, engine: 'Kovo Colima profile', host: null })
  const socket = join(pc.homedir, '.docker', 'run', 'docker.sock')
  put(socket)
  const { kovoSocket } = macPaths({ homedir: () => pc.homedir, env: {} })
  const desktop = dockerIn({ containers: new Map(), did: [] })
  const { runner } = pc.world
  pc.world.runner = async (cmd, args, options) => {
    const at = args.indexOf('--host') + 1
    if (args[at] === `unix://${socket}`) return desktop(args.slice(at + 1))
    const isElsewhere = at > 0 && args[at] !== `unix://${kovoSocket}`
    return isElsewhere ? { code: 1, stdout: '', stderr: 'no engine' } : runner(cmd, args, options)
  }
  return pc
}
