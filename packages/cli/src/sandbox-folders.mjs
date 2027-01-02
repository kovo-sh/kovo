// The sandbox shares no folders with the computer. A new one never does (`runtime/macos-folders.mjs`, `runtime/windows-folders.mjs`),
// and on Windows it starts no program of the computer either; this brings the sandbox of an
// older Kovo there, at the next start of Kovo (setup's start job, `kovo up`). That takes one restart of its machine, so it waits
// while something runs in it that a restart would interrupt. The labs stop first and come back with a copy of their app, as after
// `kovo down`: their containers read the app in the shared folder until then.
import { redactText } from './fix-prompt.mjs'
import { LAB_COPY_LABEL } from './lab-copy-leftovers.mjs'
import { labEngine } from './lab-engine.mjs'
import { PROJECT_LABEL } from './lab-network.mjs'
import { labProjectOf } from './lab-scope.mjs'
import { heldLabs, isStartingLabs, letLabsGo, stopRunningLabs } from './lab-stop.mjs'
import { askFirst } from './lab-without-record.mjs'
import { closeMachineFolders, machineFolders, openMachineFolders } from './runtime/index.mjs'
import { machineHere } from './runtime/own-machine.mjs'
import { usersOwnInMachine, whyStaysOn } from './sandbox-stop.mjs'
import { isOwnEngine, stackRuntime } from './stack-engine.mjs'
import { isKovoLabelled } from './stack-owner.mjs'
import { assertNever, capital } from './util.mjs'

/**
 * @typedef {ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>} StackConfig
 * @typedef {{ kind: 'nothing_to_do' } | { kind: 'restarted' | 'left_open', notice: string }
 *   | { kind: 'failed', reason: string, remediation: { title: string, command: string }[] }} FoldersClosed
 *   `notice`: one sentence for the user
 */

/** @param {import('./runtime/linux.mjs').ScanUse} scans @returns {string | null} a clause; null when no scan is in the way */
function scanInTheWay(scans) {
  switch (scans.kind) {
    case 'none':
      return null
    case 'unfinished':
      return `${scans.ids.length === 1 ? 'a scan has' : 'scans have'} not finished (${scans.ids.join(', ')})`
    case 'unknown':
      return `Kovo could not check whether a scan is running (${redactText(scans.reason).replace(/\.$/, '')})`
    default:
      return assertNever(scans, 'scan use')
  }
}

/** Kovo's stack, which runs meanwhile, its scan workers and its labs. @param {StackConfig} config */
export const isKovos = ({ project }) => (/** @type {import('./sandbox-stop.mjs').RunningContainer} */ container) =>
  container.labels[PROJECT_LABEL] === project || labProjectOf(container) !== undefined || isKovoLabelled(container.labels) ||
  LAB_COPY_LABEL in container.labels

/** Stop the labs, which come back at the next step. @returns {Promise<string | null>} why some still run, or may, as a clause */
export async function stopLabs(ctx, config) {
  const labs = await stopRunningLabs(ctx, labEngine(ctx, config.home, config), config.home, true)
  const whys = labs.unsure === null ? [] : [redactText(labs.unsure)]
  if (labs.kind === 'failed') return [`Docker in it did not list the labs (${redactText(labs.reason)})`, ...whys].join('; ')
  const failed = labs.labs.flatMap(({ name, stop }) => (stop.kind === 'failed' ? [`${name} (${redactText(stop.reason)})`] : []))
  if (failed.length > 0) whys.unshift(`Kovo could not stop the lab of ${failed.join(', ')}`)
  return whys.length > 0 ? whys.join('; ') : null
}

/**
 * What an end of Kovo's machine would interrupt, as a clause; null when nothing.
 * @param {StackConfig} config @param {() => Promise<import('./runtime/linux.mjs').ScanUse>} scanUse
 */
export const whyNotNow = async (ctx, config, scanUse) => (isStartingLabs(config.home, ctx.now())
  ? 'a lab is being started in it'
  : scanInTheWay(await scanUse()) ?? whyStaysOn(await usersOwnInMachine(ctx, config, isKovos(config))))

/**
 * Restart Kovo's own machine without the folders an older Kovo shared with it, unless that would interrupt something. The labs that
 * ran are marked for the caller's own next step, which brings back what `kovo down` stopped.
 * @param {object} ctx whose engine runs @param {StackConfig} config
 * @param {() => Promise<import('./runtime/linux.mjs').ScanUse>} scanUse @param {() => void} onRestart called before anything stops
 * @returns {Promise<FoldersClosed>}
 */
export async function closeSandboxFolders(ctx, config, scanUse, onRestart) {
  // Elsewhere there is nothing to look at, and asking for the engine would already open the dashboard's port.
  if (ctx.platform !== 'darwin' && ctx.platform !== 'win32') return { kind: 'nothing_to_do' }
  const runtime = await stackRuntime(ctx, config)
  const { engine } = runtime
  const before = await machineFolders(ctx, engine)
  if (before.kind === 'none' || before.kind === 'not_checked') return { kind: 'nothing_to_do' }
  const machine = machineHere(ctx)
  const shares = before.kind === 'shares_next' ? 'is still set to share' : 'still shares'
  /** @param {string} why @param {string} [next] @returns {FoldersClosed} */
  const leftOpen = (why, next = '') =>
    ({ kind: 'left_open', notice: `${capital(machine)} ${shares} folders with this computer, because ${why}${next}.` })
  if (before.kind === 'unknown') {
    const notice = `Kovo could not tell whether ${machine} shares folders with this computer: ${redactText(before.reason)}.`
    return { kind: 'left_open', notice }
  }
  const once = '; when that is over, `kovo up` restarts it without them'
  const busy = await whyNotNow(ctx, config, scanUse)
  if (busy !== null) return leftOpen(busy, once)
  // Before a lab stops for it.
  askFirst(ctx, config.home)
  onRestart()
  const labRuns = await stopLabs(ctx, config)
  if (labRuns !== null) return leftOpen(labRuns, once)
  const closed = await closeMachineFolders(ctx, config.home, runtime)
  if (closed.kind === 'blocked') return { kind: 'failed', reason: redactText(closed.reason), remediation: closed.remediation }
  // Docker starts a lab with a `restart:` policy again by itself, before it has its copy of the app.
  const again = await stopLabs(ctx, config)
  if (again !== null) return { kind: 'failed', reason: `Kovo restarted ${machine}, but ${again}.`, remediation: RETRY }
  const after = await machineFolders(ctx, engine)
  if (after.kind !== 'none') return leftOpen('a restart without them did not help')
  const its = machine.replace(/^Kovo's/, 'its')
  const notice = `Kovo restarted ${its} once, so that it shares no folders with this computer any more; all data was kept.`
  return { kind: 'restarted', notice }
}

/**
 * The labs that an older Kovo cannot start. @param {object} ctx @param {StackConfig} config
 * @param {boolean} opens as for {@link leaveSandbox}, which then stops and holds the labs that run
 * @returns {Promise<{ kind: 'read', due: boolean, stay: import('./lab-stop.mjs').LabNotLetGo[] } | { kind: 'failed', reason: string }>}
 *   `due`: {@link leaveSandbox} changes that for one; `stay`: those for which it does not; `failed`: nobody knows, `reason` is a clause
 */
export async function labsInTheWay(ctx, config, opens) {
  const ownEngine = isOwnEngine(await stackRuntime(ctx, config))
  const held = await heldLabs(ctx, labEngine(ctx, config.home, config), config.home, ownEngine, opens)
  if (held.kind === 'failed') return { kind: 'failed', reason: `Docker did not list them (${redactText(held.reason)})` }
  return { kind: 'read', due: held.mine.length > 0, stay: held.others }
}

/**
 * Leave the sandbox as an older Kovo needs it: its labs can be started without this one, and with `opens` Kovo's WSL distro ends, set as
 * that Kovo needs it (`runtime/windows-folders.mjs`). The labs that ran in that distro are marked, as by `kovo down`: the next start of a
 * Kovo brings them back. In this order, because Docker is off after it. @param {object} ctx @param {StackConfig} config
 * @param {boolean} opens
 * @returns {Promise<{ kind: 'left', held: import('./lab-stop.mjs').LabNotLetGo[] } | { kind: 'failed', reason: string }>} `held`: the
 *   labs that only this Kovo starts
 */
export async function leaveSandbox(ctx, config, opens) {
  const labRuns = opens ? await stopLabs(ctx, config) : null
  if (labRuns !== null) return { kind: 'failed', reason: labRuns }
  const labs = await letLabsGo(ctx, labEngine(ctx, config.home, config), config.home, isOwnEngine(await stackRuntime(ctx, config)))
  if (labs.kind === 'failed') return { kind: 'failed', reason: `Docker in it did not list the labs (${redactText(labs.reason)})` }
  const opened = opens ? await openMachineFolders(ctx, config.home) : null
  if (opened?.kind === 'failed') return { kind: 'failed', reason: redactText(opened.reason).replace(/\.$/, '') }
  return { kind: 'left', held: labs.left }
}

const RETRY = [{ title: 'Try again', command: 'kovo setup --json' }]
