// `kovo down` frees the memory of the machine that Kovo runs its own Docker in: it stops that machine too, once Kovo and every lab
// have stopped. One rule for the virtual machine on Linux and on a Mac and for the WSL distro on Windows (`runtime/own-machine.mjs`).
// A Docker without a machine of Kovo's own, and above all one the user already had, is left as it is.
//
// The machine stays on while something runs in it that is not Kovo's, and while another Kovo command works in it. What the Kovo
// server left behind (a scan worker, a fork of a lab) does not count: its server has stopped, and nothing uses it any more.
import { runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'
import {
  endWslKeeper, lastDocker, machineDockerOff, machineStandsStill, nativeDockerOff, offSinceDown, setupStartsMachine, stopMachine,
} from './runtime/index.mjs'
import { machineHere, machineOf, markMachineOff } from './runtime/own-machine.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { loadSetupState } from './setup-state.mjs'
import { resolveStackConfig, runStackDocker, stackRuntime } from './stack-engine.mjs'
import { isKovoLabelled } from './stack-owner.mjs'
import { lastEngine } from './stack-started.mjs'
import { capital, isQuestion } from './util.mjs'

/**
 * @typedef {{ kind: 'no_machine' } | { kind: 'stopped', machine: string } | { kind: 'left_on', machine: string, why: string }
 *   | { kind: 'failed', machine: string, reason: string }} MachineStop `why`: a clause without its period
 * @typedef {{ kind: 'only_kovos' } | { kind: 'users' | 'unknown', why: string }} InMachine what runs in Kovo's machine. `only_kovos`:
 *   Docker in that machine listed its containers, and each is Kovo's; `unknown`: it did not say; `why`: a clause without its period
 */

/** Tab: a name of a container cannot hold one. Docker prints the labels as `key=value,key=value`. */
const RUNNING_FORMAT = '{{.Names}}\t{{.Labels}}'

/** @typedef {{ name: string, labels: Record<string, string> }} RunningContainer */

/** The containers of a listing in {@link RUNNING_FORMAT}. @param {string} listed @returns {RunningContainer[]} */
const runningIn = listed =>
  listed.split(/\r?\n/).filter(line => line !== '').map(line => {
    const [name, labels = ''] = line.split('\t')
    const pairs = labels.split(',').map(label => [label.split('=')[0], label.slice(label.indexOf('=') + 1)])
    return { name, labels: Object.fromEntries(pairs) }
  })

/**
 * Whether something runs in Kovo's machine that is not Kovo's. An engine that is not ready says nothing about that: Docker may run there
 * with containers, while a program of this computer or a step after its start fails.
 * @param {object} ctx @param {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} config
 * @param {(container: RunningContainer) => boolean} isKovos @returns {Promise<InMachine>}
 */
export async function usersOwnInMachine(ctx, config, isKovos) {
  let listed
  try {
    // Without a setup file the stack runs on the system's Docker, which knows nothing of the machine.
    const { engine } = await stackRuntime(ctx, config)
    if (machineOf(engine) === null) return { kind: 'unknown', why: `Kovo reached another Docker than the one in it (${engine})` }
    listed = await runStackDocker(ctx, config, ['ps', '--format', RUNNING_FORMAT])
  } catch (error) {
    if (isQuestion(error)) throw error
    const reason = redactText(error instanceof Error ? error.message : String(error)).replace(/\.$/, '')
    return { kind: 'unknown', why: `Kovo could not ask Docker in it what still runs (${reason})` }
  }
  if (listed.code !== 0) return { kind: 'unknown', why: `Docker in it did not say what still runs (${redactText(lastLine(listed))})` }
  const others = runningIn(listed.stdout).filter(container => !isKovos(container)).map(({ name }) => name)
  if (others.length === 0) return { kind: 'only_kovos' }
  return { kind: 'users', why: `something that is not Kovo's runs in it: ${redactText(others.join(', '))}` }
}

/** Why Kovo's machine has to stay on, as a clause; null only when all that runs in it is Kovo's. @param {InMachine} found */
export const whyStaysOn = found => (found.kind === 'only_kovos' ? null : found.why)

/**
 * Stop the machine of Kovo's own Docker, once Kovo and its labs have stopped.
 * @param {object} ctx @param {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} config @returns {Promise<MachineStop>}
 */
export async function stopOwnMachine(ctx, config) {
  const stop = await stopIdleMachine(ctx, config)
  if (stop.kind === 'stopped') markMachineOff(ctx)
  return stop
}

/** {@link stopOwnMachine} without the note that the user stopped it. @type {typeof stopOwnMachine} */
async function stopIdleMachine(ctx, config) {
  const machine = machineOf((await stackRuntime(ctx, config)).engine)
  if (machine === null) return { kind: 'no_machine' }
  if (runningJobs(config.home, ctx.now()).length > 0 || activeSetupRun(config.home) !== null)
    return { kind: 'left_on', machine, why: 'another Kovo command works in it, such as `kovo setup`' }
  const why = whyStaysOn(await usersOwnInMachine(ctx, config, ({ labels }) => isKovoLabelled(labels)))
  if (why !== null) return { kind: 'left_on', machine, why }
  const stopped = await stopMachine(ctx)
  if (stopped.kind === 'failed') return { kind: 'failed', machine, reason: redactText(stopped.reason).replace(/\.$/, '') }
  return { kind: 'stopped', machine }
}

/**
 * Is the machine this Kovo home runs in off, and why? Null when it runs, or the home runs in none. It starts nothing.
 * @param {object} ctx @param {string} home @returns {Promise<'down' | 'other' | null>} `down`: `kovo down` stopped it; `other`:
 *   nothing has started it, for example since a restart of the computer
 */
export async function machineOff(ctx, home) {
  if (await offSinceDown(ctx, home)) return 'down'
  const engine = lastEngine(home, loadSetupState(home, ctx.now()))
  return engine !== null && machineOf(engine) !== null && (await machineStandsStill(ctx, home)) ? 'other' : null
}

/**
 * Is Kovo's own Docker off, so that the next command that needs it starts it? It starts nothing. A Docker of the user's is never Kovo's.
 * Where no record says which one Kovo ran in, as after `kovo setup --reset`, the one that is on this computer counts, unless setup would
 * take another one that answers.
 * @param {object} ctx @param {string} home
 */
export async function ownDockerOff(ctx, home) {
  const last = lastDocker(ctx, home)
  if (last.kind === 'users') return false
  if (await machineDockerOff(ctx, home)) return last.kind === 'own' || setupStartsMachine(ctx)
  return nativeDockerOff(ctx, home, last)
}

/** @param {'down' | 'other'} off @param {{ platform: string }} ctx */
export const machineOffText = (off, ctx) =>
  (off === 'down' ? offText(ctx) : `${capital(machineHere(ctx))} is off, and Kovo and its labs with it.`)

/**
 * Do `work`, which may have to start Kovo's machine, and stop the machine again when it was off before.
 * @template T @param {object} ctx @param {string} home @param {() => Promise<T>} work
 * @returns {Promise<{ result: T, offAgain: string, warnings: { code: string, message: string }[] }>} how that stop went, for the user
 */
export async function leavingMachineAsFound(ctx, home, work) {
  const off = await machineOff(ctx, home)
  let result
  try {
    result = await work()
  } catch (error) {
    // Why the work failed is what the user has to know.
    await stopAgain(ctx, home, off).catch(() => null)
    throw error
  }
  const machine = await stopAgain(ctx, home, off)
  if (machine?.kind === 'stopped') return { result, offAgain: ` ${machine.machine} was off before, and is off again.`, warnings: [] }
  const left = machine === null ? null : machineStopText(machine, ctx)
  return { result, offAgain: '', warnings: left === null ? [] : [{ code: 'machine_left_on', message: left }] }
}

/** @param {object} ctx @param {string} home @param {'down' | 'other' | null} was @returns {Promise<MachineStop | null>} */
async function stopAgain(ctx, home, was) {
  if (was === null || (await machineOff(ctx, home)) !== null) return null
  const config = resolveStackConfig(ctx, home)
  if (was === 'down') {
    // After `kovo down` no container of the stack is left, so one that runs was started by the user meanwhile.
    const stack = await runStackDocker(ctx, config, ['ps', '-q', '--filter', `label=${PROJECT_LABEL}=${config.project}`])
    if (stack.code === 0 && stack.stdout.trim() !== '') return null
    return stopOwnMachine(ctx, config)
  }
  const stop = await stopIdleMachine(ctx, config)
  if (stop.kind === 'stopped') await endWslKeeper(ctx)
  return stop
}

/** Windows ends the virtual machine that all WSL distros share only a minute after the last one stopped (`vmIdleTimeout`). */
const FREED = {
  win32: 'Windows gives its memory back about a minute later, if no other Linux runs in WSL',
  other: 'its memory is free again',
}

/** @param {string} machine @param {string} why a clause without its period */
export const stillRunsText = (machine, why) => `${machine} still runs and uses memory, because ${why}.`

/** What `kovo down` says about the machine; null when Kovo has none. @param {MachineStop} stop @param {{ platform: string }} ctx */
export function machineStopText(stop, { platform }) {
  switch (stop.kind) {
    case 'no_machine':
      return null
    case 'stopped':
      return `Stopped ${stop.machine} too: ${platform === 'win32' ? FREED.win32 : FREED.other}. ` +
        'The next start of Kovo takes a little longer, because it starts first.'
    case 'left_on':
      return `${capital(stillRunsText(stop.machine, stop.why))} Once that has ended, run \`kovo down\` again.`
    case 'failed':
      return `Kovo and the labs were stopped, but ${stop.machine} still runs and uses memory: ${stop.reason}.`
    default:
      throw new Error(`unhandled machine stop: ${JSON.stringify(stop)}`)
  }
}

/** What every command says that needs Kovo on, or only looks, while the machine is off. @param {{ platform: string }} ctx */
export const offText = ctx => `Kovo is off since \`kovo down\`, and so is ${machineHere(ctx)}, which holds its containers.`
