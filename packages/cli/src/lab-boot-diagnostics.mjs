// What a failed `kovo lab boot` tells the agent, from engine facts only (compose ps state, exit code, log tail, volume
// labels), so the hint names the real problem first:
//   - the entry app stopped (exited, restarting): lead with its exit and its last log line, never the listen address
//   - the app runs but Kovo gets no answer: lead with its last log line, then the address comparison
//   - the boot reused named volumes from an earlier boot of the same repo (compose derives one project name per repo
//     path): a database in them keeps the users and passwords it was first created with, which `kovo lab down` clears
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ service: string, state: string, health: string, exitCode: number | null }} ServiceState
 * @typedef {'compose_file' | 'kovo'} LabBootFixBy
 * @typedef {{ kind: 'known', names: string[] } | { kind: 'unknown', reason: string }} LabVolumes
 */

/**
 * Named volumes the lab project already has before `compose up` (left by an earlier boot of this repo).
 * @param {LabEngine} engine @param {string} project @returns {Promise<LabVolumes>}
 */
export async function existingLabVolumes(engine, project) {
  const res = await engine.docker(['volume', 'ls', '-q', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (res.code !== 0) return { kind: 'unknown', reason: lastLine(res) }
  return { kind: 'known', names: res.stdout.split(/\s+/).filter(Boolean).sort() }
}

/**
 * The sentence a start / health failure ends with when the boot reused volumes; empty when it reused none.
 * @param {LabVolumes} volumes
 */
export function reusedVolumesNote(volumes) {
  if (volumes.kind === 'unknown' || volumes.names.length === 0) return ''
  return (
    ` This boot reused ${volumes.names.length === 1 ? 'the volume' : 'the volumes'} ${volumes.names.join(', ')} from an ` +
    'earlier boot of this repo: a database there keeps the users and passwords it was first created with. If the logs ' +
    'show a login or authentication failure, run `kovo lab down --json` (it deletes the lab volumes), then boot again.'
  )
}

const quoted = line => `"${line}"`

/**
 * The hint for an entry origin Kovo could not reach, led by what the entry container's own state and logs show.
 * @param {ServiceState | undefined} state the entry service in `compose ps --all` @param {string[]} logTail
 * @param {{ service: string, origin: string }} what
 * @param {{ fixBy: LabBootFixBy, hint: string }} unreachable the address comparison (`unreachableHint`)
 * @returns {{ fixBy: LabBootFixBy, hint: string }}
 */
export function probeFailureHint(state, logTail, what, unreachable) {
  const last = logTail.at(-1)
  if (state === undefined || state.state !== 'running') {
    const exit = state?.exitCode === null || state?.exitCode === undefined ? '' : `, exit code ${state.exitCode}`
    const how = state === undefined ? 'has no container' : `is not running (${state.state}${exit})`
    return {
      fixBy: 'compose_file',
      hint:
        `${what.service} ${how}, so nothing answers at ${what.origin}.` +
        `${last === undefined ? '' : ` Its log ends with ${quoted(last)}.`} Fix the error its log shows (the app, its ` +
        'settings or the lab file), then retry.',
    }
  }
  if (unreachable.fixBy === 'kovo' || last === undefined) return unreachable
  return { fixBy: unreachable.fixBy, hint: `${what.service}'s log ends with ${quoted(last)}. ${unreachable.hint}` }
}

/**
 * The hint when no candidate entry port answered HTTP, led by the first candidate whose container stopped.
 * @param {ServiceState[]} states @param {Map<string, string[]>} logTails by service
 * @param {{ service: string, port: number, reason: string }[]} candidates
 */
export function silentEntryHint(states, logTails, candidates) {
  const tried = candidates.map(c => `${c.service}:${c.port} (${c.reason})`).join(', ')
  const head = `No candidate port answered HTTP from Kovo's network: ${tried}.`
  const stopped = candidates.find(c => states.find(s => s.service === c.service)?.state !== 'running')
  if (stopped !== undefined) {
    const state = states.find(s => s.service === stopped.service)
    const what = { service: stopped.service, origin: `${stopped.service}:${stopped.port}` }
    const lead = probeFailureHint(state, logTails.get(stopped.service) ?? [], what, { fixBy: 'compose_file', hint: '' })
    return `${lead.hint} ${head}`
  }
  return `${head} Make the app listen on 0.0.0.0, or pass --service/--port for the right entry, then retry.`
}
