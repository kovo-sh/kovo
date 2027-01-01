// A finished sandbox step whose sandbox the engine start reports as missing. "Missing" only says that no engine answered
// and none could be started, which is also what a stopped Docker Desktop or a WSL that hangs looks like. So before setup
// installs anything again, this module looks for what is left (`sandbox-left.mjs`): only positive proof that the sandbox is gone opens the
// steps again (the normal install then runs), and anything it finds, or cannot find out, leaves the sandbox alone.
import { rmSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { keptData } from './kept-data.mjs'
import { keyName, wantedPlace } from './model-providers.mjs'
import { readSignInState } from './openrouter-signin.mjs'
import { sessionPath } from './rpc.mjs'
import { forgetRestart, mayAskRestart } from './runtime/linux-restart.mjs'
import { AGAIN, kept, RUNS_WITHOUT_FILES, sandboxLeft, usersDockerGone } from './sandbox-left.mjs'
import { dropRuntimeReady } from './setup-jobs.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { localConnection, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { isPassed, reopenLostSandbox, saveSetupState } from './setup-state.mjs'
import { recordStartedStack } from './stack-fingerprint.mjs'
import { CliError, lookAtState } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./sandbox-left.mjs').SandboxLeft} SandboxLeft
 * @typedef {{ kind: 'finished', result: import('./setup-jobs.mjs').RuntimeJobResult } | { kind: 'running', poll: object }} Install
 * @typedef {{ kind: 'reopened', state: SetupState } | { kind: 'repaired' } | { kind: 'installing', poll: object }
 *   | { kind: 'issue', result: import('./setup-recovery.mjs').RuntimeIssue | import('./setup-jobs.mjs').JobError }} Recovery
 */

/**
 * {@link RUNS_WITHOUT_FILES}, unless this Linux computer already restarted because of it: then no restart ends what still runs.
 * @param {object} ctx @param {string} home @param {SandboxLeft} left @returns {Promise<SandboxLeft>}
 */
async function restartOnce(ctx, home, left) {
  if (ctx.platform !== 'linux') return left
  const host = { homedir: ctx.homedir, fs: fsp }
  if (left !== RUNS_WITHOUT_FILES) {
    await forgetRestart(host, 'sandbox-files')
    return left
  }
  if (await mayAskRestart(host, 'sandbox-files')) return left
  return kept(`Files of Kovo's sandbox are gone, but something still answers at ${localConnection(ctx, home).origin}, also after a ` +
    `restart of this computer, so setup installed nothing over it. Find the program that uses this port and stop it, ${AGAIN}.`)
}

/**
 * Before an install after a plain uninstall, which kept the record of the Docker that Kovo ran in: one of the user's that is proven
 * gone counts no more, so the install looks for another. @param {object} ctx @param {string} home
 */
export async function forgetGoneDocker(ctx, home) {
  if (await usersDockerGone(ctx, home)) recordStartedStack(home, null)
}

/** One sentence: the sandbox is gone, and what was lost with it when Kovo had already run there. */
function goneNote(what, state) {
  if (!isPassed(state.steps.start)) return `${what}, so setup installs a new one.`
  const lost = state.steps.model_key.status === 'done'
    ? `earlier runs, saved test accounts and ${keyName(wantedPlace(state))}`
    : 'earlier runs and saved test accounts'
  return `${what}, and Kovo's ${lost} were in it, so setup installs a new, empty sandbox.`
}

/**
 * Run the sandbox step's install for a sandbox whose data is still there. No step opens again: the answers and the lab are true.
 * @param {object} ctx @param {string} home @param {SetupState} state @param {() => Promise<Install>} install
 * @returns {Promise<Recovery>}
 */
async function installAgain(ctx, home, state, install) {
  dropRuntimeReady(ctx, home)
  const job = await install()
  if (job.kind === 'running') return { kind: 'installing', poll: job.poll }
  const { result } = job
  if (result.kind === 'ready') return { kind: 'repaired' }
  if (result.kind !== 'restart_required' || 'reason' in result) return { kind: 'issue', result }
  // Windows opens setup at every sign-in from now on, until the `ready` step has run again.
  saveSetupState(home, { ...state, steps: { ...state.steps, ready: { status: 'pending' } } })
  const reason = 'Windows needs a restart before Kovo can start from that disk. Save your work in other apps first. ' +
    'Kovo setup opens again when you sign in.'
  return { kind: 'issue', result: { ...result, reason, action: 'Restart Windows, then run setup again.' } }
}

/**
 * Deal with a missing sandbox: open the steps again when it is proven gone, install again around data that is still there,
 * else say what is there. Every sentence for the user is given to `say` before an install starts.
 * @param {object} ctx setup context (KOVO_HOME set) @param {string} home @param {SetupState} state
 * @param {{ checkHealth: Function, stopSignInListener: (home: string) => unknown }} deps
 * @param {() => Promise<Install>} install the sandbox step's own install @param {(note: string) => void} say
 * @returns {Promise<Recovery>}
 */
export async function recoverSandbox(ctx, home, state, deps, install, say) {
  let left = await sandboxLeft(ctx, home, state)
  const stateFile = lookAtState(home)
  // Only that file says where to ask, and no repair can start the sandbox that would tell.
  if (stateFile.kind === 'damaged' && (left === RUNS_WITHOUT_FILES || (left.kind === 'gone' && isPassed(state.steps.start)))) {
    left = kept(`Files of Kovo's sandbox are gone, and ${stateFile.file} is damaged (${stateFile.why}), so Kovo cannot tell whether its ` +
      `server still runs, and setup installed nothing over it. Restart this computer, delete that file, ${AGAIN}.`)
  }
  // Files can be deleted under a server that still runs.
  if (left.kind === 'gone' && isPassed(state.steps.start) && (await deps.checkHealth(ctx, localConnection(ctx, home))).ok)
    left = RUNS_WITHOUT_FILES
  left = await restartOnce(ctx, home, left)
  appendSetupLog(home, `sandbox=${left.kind}`)
  switch (left.kind) {
    case 'gone': {
      const damaged = await keptData(ctx)
      const note = `${goneNote(left.what, state)}${damaged.length === 0 ? '' : ' The damaged one is kept: `kovo status` says where.'}`
      say(note)
      const next = reopenLostSandbox(state, ctx.platform)
      saveSetupState(home, next)
      // They belong to the lost server, and so does the key that a finished sign-in saved there.
      rmSync(sessionPath(home), { force: true })
      if (readSignInState(home)?.kind === 'saved') deps.stopSignInListener(home)
      recordStartedStack(home, null)
      dropRuntimeReady(ctx, home)
      return { kind: 'reopened', state: next }
    }
    case 'programs_gone': {
      const note = "Programs of Kovo's sandbox are missing, but its data is still there: setup installs only the programs again."
      say(note)
      return installAgain(ctx, home, state, install)
    }
    case 'disk_left': {
      say('Kovo found its earlier data and is starting from it: Windows no longer listed its sandbox, but the disk is still there.')
      return installAgain(ctx, home, state, install)
    }
    case 'reused_down':
    case 'kept': {
      const reason = left.kind === 'kept' ? left.reason : `${left.cause}. ${left.fix}`
      const remediation = [{ title: 'Run setup again after doing what the message says', command: STEP_COMMAND_RESUME }]
      return { kind: 'issue', result: { kind: 'blocked', reason, remediation } }
    }
    default:
      throw new CliError(`Unexpected sandbox check: ${String(/** @type {any} */ (left).kind)}`)
  }
}
