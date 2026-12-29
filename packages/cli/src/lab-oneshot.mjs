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
 *
 * With the value `"once"` that label marks a one-shot that stops on data it already filled: once it has exited 0, no start runs
 * it again while the lab keeps its volumes (`lab-seed-once.mjs`).
 */
import { posix } from 'node:path'
import { currentOverride, TRUST_SERVICE } from './lab-egress.mjs'
import { LAB_PROBE_PAUSE_MS, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'

/** Compose label marking a one-shot: `"true"`, one no other service waits on; `"once"`, one to run once per lab data. */
export const ONE_SHOT_LABEL = 'sh.kovo.one-shot'
const ONCE = 'once'
/** The `depends_on` condition that makes the service waited on a one-shot. */
export const COMPLETED = 'service_completed_successfully'
/** The `depends_on` conditions, the one that asks for least first. */
const CONDITIONS = Object.freeze(['service_started', 'service_healthy', COMPLETED])

/**
 * @typedef {ReturnType<typeof import('./stack.mjs').parseComposePs>[number]} ServiceState
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {{ service: string, state: string, exitCode: number, startedAt: number, finishedAt: number }} ServiceRun
 *   a container's last run (epoch ms)
 * @typedef {{ kind: 'seeded', waitFor: string[] } | { kind: 'failed' }} OneShotOutcome `seeded`: every stopped
 *   service is a one-shot that exited 0; `waitFor` lists the long-running services still to wait for
 * @typedef {{ services?: Record<string, { depends_on?: Record<string, { condition?: string, required?: boolean }>,
 *   labels?: Record<string, string>, tmpfs?: string[], volumes?: { type: string, target: string }[] }> }} OneShotModel normalized compose model (`compose config --format json`)
 * @typedef {{ condition: string, required: boolean }} Wait one `depends_on` entry
 * @typedef {{ kind: 'done' } | { kind: 'failed', service: string, hint: string }
 *   | { kind: 'cannot_tell', reason: string }} LabelledOneShotsOutcome `cannot_tell`: the engine did not say how they are
 */

/**
 * Services the lab file marks with {@link ONE_SHOT_LABEL}. @param {OneShotModel} model @returns {Set<string>}
 */
export const labelledOneShots = model => labelledWith(model, ['true', ONCE])

/** The one-shots to run once per lab data. @param {OneShotModel} model @returns {Set<string>} */
export const onceSeeds = model => labelledWith(model, [ONCE])

/** @param {OneShotModel} model @param {string[]} values @returns {Set<string>} */
function labelledWith(model, values) {
  const labelled = Object.entries(model?.services ?? {}).filter(([, service]) => values.includes(service?.labels?.[ONE_SHOT_LABEL] ?? ''))
  return new Set(labelled.map(([name]) => name))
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

const STOPPED = Object.freeze(['exited', 'dead'])

/** Folders that hold scratch files by convention (sockets, locks, caches): losing them loses no data a seed wrote. */
const SCRATCH_DIRS = Object.freeze(['/tmp', '/var/tmp', '/run', '/var/run'])
const isScratch = path => SCRATCH_DIRS.some(dir => path === dir || path.startsWith(`${dir}/`))

/** Whether a service keeps a folder other than scratch in memory. @param {OneShotModel['services'][string]} service */
export function keepsDataInMemory(service) {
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

/**
 * The waits that `starting` services lose when `compose up --no-deps` starts them without the others. Compose keeps the waits
 * among the services it starts, but one that led through a service left out (Auth waits for a finished one-shot, which waited
 * for the database) is gone. So whoever waited for a service left out waits for what that one waited for, through any number
 * of them, under the same condition; of two conditions on one service, the one that asks for more.
 * @param {OneShotModel} model @param {Set<string>} starting
 * @returns {Record<string, Record<string, Wait>>} per service, the `depends_on` entries to add or tighten
 */
export function handedOnWaits(model, starting) {
  const needsOf = name => Object.entries(model.services?.[name]?.depends_on ?? {})
  const strictest = conditions => CONDITIONS[Math.max(...conditions.map(c => CONDITIONS.indexOf(c ?? CONDITIONS[0])))]
  /** @type {Record<string, Record<string, Wait>>} */
  const added = {}
  for (const name of starting) {
    /** @type {Map<string, Wait>} */
    const waits = new Map()
    const seen = new Set()
    /** @param {string} left a service not started @param {boolean} required false once any step on the way is optional */
    const follow = (left, required) => {
      if (seen.has(`${required} ${left}`)) return
      seen.add(`${required} ${left}`)
      for (const [target, spec] of needsOf(left)) {
        const needed = required && spec.required !== false
        if (!starting.has(target)) {
          follow(target, needed)
          continue
        }
        const known = waits.get(target) ?? model.services?.[name]?.depends_on?.[target]
        waits.set(target, {
          condition: strictest([spec.condition, known?.condition]),
          required: needed || (known !== undefined && known.required !== false),
        })
      }
    }
    for (const [target, spec] of needsOf(name)) if (!starting.has(target)) follow(target, spec.required !== false)
    if (waits.size > 0) added[name] = Object.fromEntries(waits)
  }
  return added
}

/** One line per container; the times are the engine's own, so they compare with each other whatever the host clock says. */
const RUN_FORMAT =
  `{{index .Config.Labels "${SERVICE_LABEL}"}} {{.State.Status}} {{.State.ExitCode}} {{.State.StartedAt}} {{.State.FinishedAt}}`

/**
 * The override for starting only `names`, with the waits that led through the services left out ({@link handedOnWaits}).
 * @param {string} override @param {OneShotModel} model @param {string[]} names @returns {string}
 */
export function withHandedOnWaits(override, model, names) {
  const added = Object.entries(handedOnWaits(model, new Set(names)))
  if (added.length === 0) return override
  return currentOverride(override, services => {
    for (const [name, waits] of added) {
      const own = (services[name] ??= {})
      own.depends_on = { ...own.depends_on, ...waits }
    }
  })
}

/**
 * One line of `format` per container of a lab (without the ones of `docker compose run`).
 * @param {LabEngine} engine @param {string} project @param {string} format
 * @returns {Promise<{ kind: 'known', lines: string[] } | { kind: 'unknown', said: RunResult }>}
 */
async function inspectLab(engine, project, format) {
  const filters = [`label=${PROJECT_LABEL}=${project}`, 'label=com.docker.compose.oneoff=False']
  const ids = await engine.docker(['ps', '-aq', ...filters.flatMap(filter => ['--filter', filter])])
  if (ids.code !== 0) return { kind: 'unknown', said: ids }
  const list = ids.stdout.split(/\s+/).filter(Boolean)
  if (list.length === 0) return { kind: 'known', lines: [] }
  const said = await engine.docker(['inspect', '--type', 'container', '--format', format, ...list])
  if (said.code !== 0) return { kind: 'unknown', said }
  return { kind: 'known', lines: said.stdout.split(/\r?\n/).map(line => line.trim()).filter(Boolean) }
}

/**
 * The containers of a lab with the times of their last run.
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'known', runs: ServiceRun[] } | { kind: 'unknown', said: RunResult }>}
 */
export async function serviceRuns(engine, project) {
  const seen = await inspectLab(engine, project, RUN_FORMAT)
  if (seen.kind === 'unknown') return seen
  const rows = seen.lines.map(line => line.split(/\s+/)).filter(row => row.length === 5)
  const runs = rows.map(([service, state, exitCode, startedAt, finishedAt]) => ({
    service, state, exitCode: Number(exitCode), startedAt: Date.parse(startedAt), finishedAt: Date.parse(finishedAt),
  }))
  return { kind: 'known', runs }
}

/** The engine's error comes last: it has spaces. */
const START_FORMAT = `{{.Id}} {{index .Config.Labels "${SERVICE_LABEL}"}} {{.State.FinishedAt}} {{json .State.Error}}`
/**
 * What the engine records when its caller gave up while a container was starting, as `compose up --wait` does with every
 * start under way once one container ends. The container then reads as exited (128), although nothing in it ran.
 */
const GAVE_UP = 'context canceled'

/**
 * `states` as this start left them: a stopped container it never ran counts as only created. That is one whose start was
 * given up, and one whose last end is from before (`up` stopped before its turn), unless it was left alone on purpose.
 * When the engine does not say, the states stand.
 * @param {LabEngine} engine @param {import('./lab-boot-diagnostics.mjs').BootStops} boot @param {ServiceState[]} states
 * @param {Set<string>} leftAlone finished one-shots this start does not run @returns {Promise<ServiceState[]>}
 */
export async function statesOfStart(engine, { project, before }, states, leftAlone) {
  const seen = await inspectLab(engine, project, START_FORMAT)
  if (seen.kind === 'unknown') return states
  const ends = new Map(before.kind === 'known' ? before.rows.map(row => [row.id, row.finishedAt]) : [])
  const idle = new Set()
  for (const line of seen.lines) {
    const [id, service, finishedAt] = line.split(' ', 3)
    if (line.includes(GAVE_UP) || (!leftAlone.has(service) && ends.get(id) === finishedAt)) idle.add(service)
  }
  return states.map(s => (STOPPED.includes(s.state) && idle.has(s.service) ? { ...s, state: 'created', exitCode: 0 } : s))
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
 * `kovo-trust` stays finished: it writes only to its own volume. So does a seed labelled `once`, whose data is in a volume.
 * @param {LabEngine} engine @param {string} project @param {OneShotModel} model with the services Kovo's override adds
 * @returns {Promise<{ kind: 'known', services: string[] } | { kind: 'unknown', said: RunResult }>}
 */
export async function oneShotsToRefill(engine, project, model) {
  const services = model.services ?? {}
  const oneShots = oneShotServices(model)
  const once = onceSeeds(model)
  const seeds = [...oneShots].filter(name => name !== TRUST_SERVICE && !once.has(name) && Object.hasOwn(services, name))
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
 * @param {Set<string>} labelled {@link labelledOneShots} nobody waits on: in `waitFor` only while they have yet to start
 * @returns {OneShotOutcome}
 */
export function oneShotOutcome(states, oneShots, labelled) {
  const done = states.filter(s => completedOneShot(s, oneShots))
  const rest = states.filter(s => !completedOneShot(s, oneShots))
  const stopped = s => STOPPED.includes(s.state) || s.health === 'unhealthy'
  if (done.length === 0 || rest.length === 0 || rest.some(stopped)) return { kind: 'failed' }
  const waitFor = [...new Set(rest.filter(s => s.state === 'created' || !labelled.has(s.service)).map(s => s.service))].sort()
  return waitFor.length ? { kind: 'seeded', waitFor } : { kind: 'failed' }
}

/**
 * Once the app answers, wait for every labelled one-shot to exit: exit 0 is done; a non-zero exit, a missing
 * container or the boot deadline fails with the service to show the log tail of.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx
 * @param {() => Promise<import('./lab-up-failure.mjs').StatesRead>} readStates `compose ps --all` rows
 * @param {Set<string>} labelled {@link labelledOneShots}
 * @param {number} deadline the boot wall clock (epoch ms)
 * @returns {Promise<LabelledOneShotsOutcome>}
 */
export async function awaitLabelledOneShots(ctx, readStates, labelled, deadline) {
  if (labelled.size === 0) return { kind: 'done' }
  for (;;) {
    const read = await readStates()
    if (read.kind === 'unknown') {
      const names = [...labelled].sort().join(', ')
      const what = `Kovo could not read whether ${names} has finished: ${read.reason}`
      return { kind: 'cannot_tell', reason: `${what}. A second try helps: run \`kovo lab boot --json\` again.` }
    }
    const { states } = read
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
