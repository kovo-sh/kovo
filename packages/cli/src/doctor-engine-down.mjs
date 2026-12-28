// The rows of `kovo doctor` when the Docker engine that Kovo uses does not answer: whose engine it is, why it does not run, and
// what the user does about it.
import { existsSync } from 'node:fs'
import { check, engineHost, FAIL, firstLine } from './doctor-scan-checks.mjs'
import { identity } from './runtime/linux-host.mjs'
import { describeBlocked, hostFixes } from './runtime/linux-root-fixes.mjs'
import { reusedDockerDown } from './sandbox-left.mjs'
import { selectedLinuxEngine, setupStatePath } from './setup-state.mjs'
import { ManagedEngineError } from './stack-engine.mjs'

/**
 * @typedef {{ kind: import('./runtime/linux-vm-runtime.mjs').VmMissing['state'] } | { kind: 'other', reason: string }} Refusal
 * @typedef {{ code: number, stdout: string, stderr: string, refused?: Refusal }} DockerAnswer `refused`: Kovo could not get its
 *   engine to run, and this is why; no docker command ran
 * @typedef {Awaited<ReturnType<typeof hostNeeds>>} Needs
 */

const NOT_CHECKED = 'not checked: the Docker engine that Kovo uses does not run'
const DOCKER_FIRST = 'Fix the "Docker CLI & daemon" check first.'

/** Does the `docker` row name the cause? @param {Needs} needs */
const causeKnown = needs => ['missing', 'reused_down', 'vm_down'].includes(needs.kind)

/**
 * Why the engine of a set up Kovo does not answer, from the same checks as `kovo setup`: the Docker the user already had is
 * down (`reused_down`), Kovo's VM or the Docker in it does not run (`vm_down`), or what Kovo's own Linux engine still needs from
 * this computer.
 * @param {object} ctx @param {string} home @param {DockerAnswer} info what `docker info` said
 * @returns {Promise<{ kind: 'not_ours' } | { kind: 'nothing' } | { kind: 'unknown', detail: string }
 *   | { kind: 'reused_down', cause: string, fix: string }
 *   | { kind: 'missing' | 'vm_down', detail: string, hint: string }>}
 */
export async function hostNeeds(ctx, home, info) {
  if (!existsSync(setupStatePath(home))) return { kind: 'not_ours' }
  try {
    const down = await reusedDockerDown(ctx, home)
    if (down !== null) return down
    if (ctx.platform !== 'linux') return { kind: 'not_ours' }
    if (selectedLinuxEngine(home) !== 'native') return vmDown(info)
    const host = { ...engineHost(ctx), sleep: ctx.sleep }
    const found = await hostFixes(host, await identity(host))
    if (found.kind === 'blocked') {
      const { reason, remediation } = describeBlocked(found)
      const steps = remediation.map(({ title, command }) => (command === null ? title : `${title}: \`${command}\``))
      return { kind: 'missing', detail: reason, hint: `${steps.join('. ')}.` }
    }
    if (found.steps.length === 0) return { kind: 'nothing' }
    return {
      kind: 'missing',
      detail: `The sandbox needs a one-time system change: ${found.reasons.join('; ')}.`,
      hint: 'Run `kovo setup --json`: it writes one script with these changes, for an administrator of this computer to run.',
    }
  } catch (error) {
    return { kind: 'unknown', detail: `Kovo could not check what this computer is missing: ${error?.message ?? error}` }
  }
}

/** Why Kovo's engine did not run, from the error a stack command threw for it. @param {Error} error @returns {Refusal} */
export function refusalOf(error) {
  const result = error instanceof ManagedEngineError ? error.result : null
  return result?.kind === 'missing' && 'state' in result ? { kind: result.state } : { kind: 'other', reason: error.message }
}

/** @param {DockerAnswer} info */
function vmDown(info) {
  const start = "Run `kovo setup --json`: it starts Kovo's VM, or says what to do."
  const row = (detail, hint = start) => ({ kind: /** @type {const} */ ('vm_down'), detail, hint })
  const { refused } = info
  if (refused === undefined) {
    return row(`Kovo's VM does not work. Docker in it does not answer: ${firstLine(info.stderr) || `exit ${info.code}`}`)
  }
  switch (refused.kind) {
    case 'no_disk':
      return row("Kovo's VM is no longer on this computer.")
    case 'programs_damaged':
      return row('Programs that Kovo runs its VM with (docker, compose or buildx) are missing or damaged, but its data is still there.',
        'Run `kovo setup --json`: it puts the programs back and keeps the data.')
    case 'other':
      return row(`Kovo's VM does not work. ${refused.reason}`)
    default:
      throw new Error(`unhandled engine refusal: ${JSON.stringify(refused)}`)
  }
}

/** The `docker` row when the engine does not answer. @param {Awaited<ReturnType<typeof hostNeeds>>} needs */
export function dockerDownCheck(info, needs) {
  const row = (detail, hint) => check('docker', 'Docker CLI & daemon', true, FAIL, detail, hint)
  const said = firstLine(info.stderr) || `docker info exited ${info.code}`
  const start = 'Start the Docker daemon / Docker Desktop and make sure your user can reach it.'
  switch (needs.kind) {
    case 'reused_down':
      return row(`${needs.cause}.`, needs.fix)
    case 'missing':
    case 'vm_down':
      return row(needs.detail, needs.hint)
    case 'nothing':
      return row(said, "Run `kovo setup --json`: it starts Kovo's Docker engine, or says why it does not start.")
    case 'unknown':
      return row(`${said}; ${needs.detail}`, start)
    case 'not_ours':
      return row(said, info.code === 127 ? 'Install Docker (https://docs.docker.com/get-docker/).' : start)
    default:
      throw new Error(`unhandled host needs: ${JSON.stringify(needs)}`)
  }
}

/** Without its engine a Docker plugin row fails too: its own words would repeat the cause or name the wrong fix. */
export const behindDocker = (row, needs) =>
  (causeKnown(needs) && row.status === FAIL ? { ...row, detail: NOT_CHECKED, hint: DOCKER_FIRST } : row)

/** @param {Needs} needs */
export const dockerApiHint = needs => (causeKnown(needs) ? DOCKER_FIRST : 'Start the Docker daemon, then re-run `kovo doctor`.')

/** The engine's own report, which nobody can give either. @template {{ status: string }} P @param {P} profile @param {Needs} needs */
export const profileBehindDocker = (profile, needs) =>
  (causeKnown(needs) && profile.status === 'unavailable' ? { ...profile, detail: `${NOT_CHECKED}.`, hint: DOCKER_FIRST } : profile)
