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
import { LAB_PROBE_PAUSE_MS, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'

/** Compose label (value `"true"`) marking a one-shot service no other service waits on. */
export const ONE_SHOT_LABEL = 'sh.kovo.one-shot'
/** The `depends_on` condition that makes the service waited on a one-shot. */
const COMPLETED = 'service_completed_successfully'

/**
 * @typedef {ReturnType<typeof import('./stack.mjs').parseComposePs>[number]} ServiceState
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {{ service: string, state: string, exitCode: number, startedAt: number, finishedAt: number }} ServiceRun
 *   a container's last run (epoch ms)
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

/** A one-shot that ran to completion. @param {Pick<ServiceState, 'service' | 'state' | 'exitCode'>} state
 * @param {Set<string>} oneShots */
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

/** Whether `service` starts only after `target`, through any chain of `depends_on`. @param {OneShotModel} model */
function startsAfter(model, service, target, seen = new Set()) {
  if (seen.has(service)) return false
  seen.add(service)
  const needs = Object.keys(model.services?.[service]?.depends_on ?? {})
  return needs.includes(target) || needs.some(name => startsAfter(model, name, target, seen))
}

/** One line per container; the times are the engine's own, so they compare with each other whatever the host clock says. */
const RUN_FORMAT =
  `{{index .Config.Labels "${SERVICE_LABEL}"}} {{.State.Status}} {{.State.ExitCode}} {{.State.StartedAt}} {{.State.FinishedAt}}`

/**
 * The containers of a lab with the times of their last run (without the ones of `docker compose run`).
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'known', runs: ServiceRun[] } | { kind: 'unknown', said: RunResult }>}
 */
async function serviceRuns(engine, project) {
  const filters = [`label=${PROJECT_LABEL}=${project}`, 'label=com.docker.compose.oneoff=False']
  const ids = await engine.docker(['ps', '-aq', ...filters.flatMap(filter => ['--filter', filter])])
  if (ids.code !== 0) return { kind: 'unknown', said: ids }
  const list = ids.stdout.split(/\s+/).filter(Boolean)
  if (list.length === 0) return { kind: 'known', runs: [] }
  const said = await engine.docker(['inspect', '--type', 'container', '--format', RUN_FORMAT, ...list])
  if (said.code !== 0) return { kind: 'unknown', said }
  const rows = said.stdout.split(/\r?\n/).map(line => line.trim().split(/\s+/)).filter(row => row.length === 5)
  const runs = rows.map(([service, state, exitCode, startedAt, finishedAt]) => ({
    service, state, exitCode: Number(exitCode), startedAt: Date.parse(startedAt), finishedAt: Date.parse(finishedAt),
  }))
  return { kind: 'known', runs }
}

/** Whether what `service` had in memory when `seed` finished is gone: it stopped, or was started since. */
const forgotSince = (service, seed) =>
  !['running', 'paused'].includes(service.state) || service.startedAt > seed.finishedAt

/**
 * The finished one-shots that must run again. A `tmpfs` is emptied when its container stops, so what a seed wrote there is
 * gone although the seed reads as finished: left alone, the lab would come back healthy without users or data. Whether the
 * service runs now says nothing: under a `restart:` policy Docker starts it again before Kovo looks. So its start is
 * compared with the seed's end. A service that waits for a seed always starts after it, and that seed cannot have filled
 * it. Kovo cannot see which seed filled which folder, so once one lost its data all of them run again, as on every boot.
 * `kovo-trust` stays finished: it writes only to its own volume.
 * @param {LabEngine} engine @param {string} project @param {OneShotModel} model with the services Kovo's override adds
 * @returns {Promise<{ kind: 'known', services: string[] } | { kind: 'unknown', said: RunResult }>}
 */
export async function oneShotsToRefill(engine, project, model) {
  const services = model.services ?? {}
  const oneShots = oneShotServices(model)
  const seeds = [...oneShots].filter(name => name !== TRUST_SERVICE && Object.hasOwn(services, name))
  const inMemory = Object.keys(services).filter(name => !oneShots.has(name) && keepsDataInMemory(services[name]))
  if (seeds.length === 0 || inMemory.length === 0) return { kind: 'known', services: [] }
  const seen = await serviceRuns(engine, project)
  if (seen.kind === 'unknown') return seen
  const finished = seen.runs.filter(run => seeds.includes(run.service) && completedOneShot(run, oneShots))
  const emptied = seen.runs.some(
    run =>
      inMemory.includes(run.service) &&
      finished.some(seed => forgotSince(run, seed) && !startsAfter(model, run.service, seed.service)),
  )
  return { kind: 'known', services: emptied ? [...new Set(finished.map(seed => seed.service))].sort() : [] }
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
