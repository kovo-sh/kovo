/**
 * One-shot lab services (a seed, a migration, Kovo's own `kovo-trust`): a service another service depends on with
 * `condition: service_completed_successfully` runs once and exits. `docker compose up --wait` can report such a
 * service's exit as a failed start even when it exited 0, so `kovo lab boot` reads the container states: when every
 * stopped service is a one-shot that exited 0, the boot waits for the long-running services alone instead of failing.
 * A one-shot that exits non-zero still fails the boot (with its log tail).
 *
 * A seed nobody waits on (one that signs accounts up through the running app) carries the compose label
 * `sh.kovo.one-shot: "true"` instead: the boot never restarts it, and once the app answers it waits for the seed to
 * exit; exit 0 is done, anything else fails the boot with the seed's log tail.
 */
import { posix } from 'node:path'
import { TRUST_SERVICE } from './lab-egress.mjs'
import { LAB_PROBE_PAUSE_MS } from './lab-network.mjs'

/** Compose label (value `"true"`) marking a one-shot service no other service waits on. */
export const ONE_SHOT_LABEL = 'sh.kovo.one-shot'
/** The `depends_on` condition that makes the service waited on a one-shot. */
const COMPLETED = 'service_completed_successfully'

/**
 * @typedef {ReturnType<typeof import('./stack.mjs').parseComposePs>[number]} ServiceState
 * @typedef {{ kind: 'seeded', waitFor: string[] } | { kind: 'failed' }} OneShotOutcome `seeded`: every stopped
 *   service is a one-shot that exited 0; `waitFor` lists the long-running services still to wait for
 * @typedef {{ services?: Record<string, { depends_on?: Record<string, { condition?: string }>,
 *   labels?: Record<string, string>, tmpfs?: string[], volumes?: { type: string, target: string }[] }> }} OneShotModel normalized compose model (`compose config --format json`)
 * @typedef {{ kind: 'done' } | { kind: 'failed', service: string, hint: string }} LabelledOneShotsOutcome
 */

/**
 * Services the lab file marks with {@link ONE_SHOT_LABEL}. @param {OneShotModel} model @returns {Set<string>}
 */
export function labelledOneShots(model) {
  const names = new Set()
  for (const [name, service] of Object.entries(model?.services ?? {}))
    if (service?.labels?.[ONE_SHOT_LABEL] === 'true') names.add(name)
  return names
}

/**
 * Names of the one-shot services of a normalized compose model, plus `kovo-trust` and the labelled ones.
 * @param {OneShotModel} model @returns {Set<string>}
 */
export function oneShotServices(model) {
  const names = new Set([TRUST_SERVICE, ...labelledOneShots(model)])
  for (const service of Object.values(model?.services ?? {}))
    for (const [dependency, spec] of Object.entries(service?.depends_on ?? {}))
      if (spec?.condition === COMPLETED) names.add(dependency)
  return names
}

/**
 * Whether a recorded lab runs any one-shot: the lab file's own, or one Kovo's override adds (every one of those is waited
 * on, and Kovo writes the override as JSON). @param {OneShotModel} model the lab file's @param {string} override
 */
export const runsOneShots = (model, override) =>
  [...oneShotServices(model)].some(name => Object.hasOwn(model.services ?? {}, name)) || override.includes(`"${COMPLETED}"`)

/** A one-shot that ran to completion. @param {ServiceState} state @param {Set<string>} oneShots */
export const completedOneShot = (state, oneShots) =>
  oneShots.has(state.service) && state.state === 'exited' && state.exitCode === 0

/** Folders that hold scratch files by convention (sockets, locks, caches): losing them loses no data a seed wrote. */
const SCRATCH_DIRS = Object.freeze(['/tmp', '/var/tmp', '/run', '/var/run'])
const isScratch = path => SCRATCH_DIRS.some(dir => path === dir || path.startsWith(`${dir}/`))

/** Whether a service keeps a folder other than scratch in memory. @param {OneShotModel['services'][string]} service */
function keepsDataInMemory(service) {
  // A `tmpfs` entry is `<path>[:<options>]`.
  const short = (service.tmpfs ?? []).map(entry => entry.split(':')[0])
  const long = (service.volumes ?? []).filter(volume => volume.type === 'tmpfs').map(volume => volume.target)
  return [...short, ...long].some(path => !isScratch(posix.normalize(path)))
}

/**
 * The finished one-shots a restart must run again. A `tmpfs` is emptied when its container stops, so what a seed wrote
 * there is gone although the seed reads as finished: left alone, the lab would come back healthy without users or data.
 * Kovo cannot see which seed filled which folder, so all of them run again, as on every boot. A service that still runs
 * kept its memory and asks for nothing. `kovo-trust` stays finished: it writes only to its own volume.
 * @param {OneShotModel} model @param {ServiceState[]} states `compose ps --all` rows from before the restart
 * @returns {string[]}
 */
export function oneShotsToRefill(model, states) {
  const oneShots = oneShotServices(model)
  const stopped = new Set(states.filter(s => s.state === 'exited' || s.state === 'dead').map(s => s.service))
  const cleared = Object.entries(model.services ?? {}).some(
    ([name, service]) => !oneShots.has(name) && stopped.has(name) && keepsDataInMemory(service),
  )
  if (!cleared) return []
  const finished = states.filter(s => s.service !== TRUST_SERVICE && completedOneShot(s, oneShots)).map(s => s.service)
  return [...new Set(finished)].filter(name => Object.hasOwn(model.services, name)).sort()
}

/**
 * After a failed `compose up --wait`: did it fail only because one-shots exited 0?
 * @param {ServiceState[]} states `compose ps --all` rows
 * @param {Set<string>} oneShots {@link oneShotServices}
 * @param {Set<string>} labelled {@link labelledOneShots}: never in `waitFor` (`up` would start an exited one again)
 * @returns {OneShotOutcome}
 */
export function oneShotOutcome(states, oneShots, labelled) {
  const done = states.filter(s => completedOneShot(s, oneShots))
  const rest = states.filter(s => !completedOneShot(s, oneShots))
  const stopped = s => s.state === 'exited' || s.state === 'dead' || s.health === 'unhealthy'
  if (done.length === 0 || rest.length === 0 || rest.some(stopped)) return { kind: 'failed' }
  const waitFor = [...new Set(rest.map(s => s.service))].filter(name => !labelled.has(name)).sort()
  return waitFor.length ? { kind: 'seeded', waitFor } : { kind: 'failed' }
}

/**
 * Once the app answers, wait for every labelled one-shot to exit: exit 0 is done; a non-zero exit, a missing
 * container or the boot deadline fails with the service to show the log tail of.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx
 * @param {() => Promise<ServiceState[]>} readStates `compose ps --all` rows
 * @param {Set<string>} labelled {@link labelledOneShots}
 * @param {number} deadline the boot wall clock (epoch ms)
 * @returns {Promise<LabelledOneShotsOutcome>}
 */
export async function awaitLabelledOneShots(ctx, readStates, labelled, deadline) {
  if (labelled.size === 0) return { kind: 'done' }
  for (;;) {
    const states = await readStates()
    let running = null
    for (const name of [...labelled].sort()) {
      const state = states.find(s => s.service === name)
      if (state === undefined) {
        return { kind: 'failed', service: name, hint: `${name} (labelled ${ONE_SHOT_LABEL}) never started.` }
      }
      if (state.state === 'exited' || state.state === 'dead') {
        if (state.exitCode !== 0) {
          const hint = `${name} exited (${state.exitCode ?? '?'}). Fix it using its log tail, then retry.`
          return { kind: 'failed', service: name, hint }
        }
      } else running ??= name
    }
    if (running === null) return { kind: 'done' }
    if (ctx.now() >= deadline) {
      const hint = `${running} (labelled ${ONE_SHOT_LABEL}) was still running when the boot wait ended: it must exit when done.`
      return { kind: 'failed', service: running, hint }
    }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
}
