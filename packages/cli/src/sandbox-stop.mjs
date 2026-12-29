// `kovo down` frees the memory of the machine that Kovo runs its own Docker in: it stops that machine too, once Kovo and every lab
// have stopped. One rule for the virtual machine on Linux and on a Mac and for the WSL distro on Windows (`runtime/own-machine.mjs`).
// A Docker without a machine of Kovo's own, and above all one the user already had, is left as it is.
//
// The machine stays on while something runs in it that is not Kovo's, and while another Kovo command works in it. What the Kovo
// server left behind (a scan worker, a fork of a lab) does not count: its server has stopped, and nothing uses it any more.
import { runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { lastLine } from './lab-network.mjs'
import { stopMachine } from './runtime/index.mjs'
import { machineHere, machineOf, markMachineOff } from './runtime/own-machine.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { runStackDocker, stackRuntime } from './stack-engine.mjs'
import { isKovoLabelled } from './stack-owner.mjs'

/**
 * @typedef {{ kind: 'no_machine' } | { kind: 'stopped', machine: string } | { kind: 'left_on', machine: string, why: string }
 *   | { kind: 'failed', machine: string, reason: string }} MachineStop `why`: a clause without its period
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
 * Why Kovo's machine has to stay on for something in it that is not Kovo's, as a clause; null when nothing is.
 * @param {object} ctx @param {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} config
 * @param {(container: RunningContainer) => boolean} isKovos @returns {Promise<string | null>}
 */
export async function usersOwnInMachine(ctx, config, isKovos) {
  const listed = await runStackDocker(ctx, config, ['ps', '--format', RUNNING_FORMAT])
  if (listed.code !== 0) return `Docker in it did not say what still runs (${redactText(lastLine(listed))})`
  const others = runningIn(listed.stdout).filter(container => !isKovos(container)).map(({ name }) => name)
  return others.length > 0 ? `something that is not Kovo's runs in it: ${redactText(others.join(', '))}` : null
}

/**
 * Stop the machine of Kovo's own Docker, once Kovo and its labs have stopped.
 * @param {object} ctx @param {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} config @returns {Promise<MachineStop>}
 */
export async function stopOwnMachine(ctx, config) {
  const machine = machineOf((await stackRuntime(ctx, config)).engine)
  if (machine === null) return { kind: 'no_machine' }
  if (runningJobs(config.home, ctx.now()).length > 0 || activeSetupRun(config.home) !== null)
    return { kind: 'left_on', machine, why: 'another Kovo command works in it, such as `kovo setup`' }
  const why = await usersOwnInMachine(ctx, config, ({ labels }) => isKovoLabelled(labels))
  if (why !== null) return { kind: 'left_on', machine, why }
  const stopped = await stopMachine(ctx)
  if (stopped.kind === 'failed') return { kind: 'failed', machine, reason: redactText(stopped.reason).replace(/\.$/, '') }
  markMachineOff(ctx)
  return { kind: 'stopped', machine }
}

/** Windows ends the virtual machine that all WSL distros share only a minute after the last one stopped (`vmIdleTimeout`). */
const FREED = {
  win32: 'Windows gives its memory back about a minute later, if no other Linux runs in WSL',
  other: 'its memory is free again',
}

/** What `kovo down` says about the machine; null when Kovo has none. @param {MachineStop} stop @param {{ platform: string }} ctx */
export function machineStopText(stop, { platform }) {
  switch (stop.kind) {
    case 'no_machine':
      return null
    case 'stopped':
      return `Stopped ${stop.machine} too: ${platform === 'win32' ? FREED.win32 : FREED.other}. ` +
        'The next start of Kovo takes a little longer, because it starts first.'
    case 'left_on':
      return `${capital(stop.machine)} still runs and uses memory, because ${stop.why}. Once that has ended, run \`kovo down\` again.`
    case 'failed':
      return `Kovo and the labs were stopped, but ${stop.machine} still runs and uses memory: ${stop.reason}.`
    default:
      throw new Error(`unhandled machine stop: ${JSON.stringify(stop)}`)
  }
}

/** @param {string} text */
const capital = text => `${text.slice(0, 1).toUpperCase()}${text.slice(1)}`

/** What every command says that needs Kovo on, or only looks, while the machine is off. @param {{ platform: string }} ctx */
export const offText = ctx => `Kovo is off since \`kovo down\`, and so is ${machineHere(ctx)}, which holds its containers.`
