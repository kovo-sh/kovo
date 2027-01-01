// Bringing a lab's containers up and deciding whether that worked, for a first boot (`lab-boot.mjs`) and a restart
// (`lab-restore.mjs`) alike (`bringLabUp`), and why it failed (`diagnoseFailedUp`): an engine that cannot apply the CPU limits
// the lab file asks for, the container Docker refused, Kovo's own services, memory, the lab's Supabase, a database called ready too
// early, the network, a service that only needs longer than the start waits, else the lab file. The whole output goes to Kovo's log
// without the lab's secrets; the result carries only the tail of what each service logged since this start (`lab-start-logs.mjs`).
// A fake-vendor container can also stop after `up` was content with it:
// `diagnoseStoppedFake` blames it by the same rule.
import { askEngineLimits, limitNames } from './container-limits.mjs'
import { redactText } from './fix-prompt.mjs'
import { updateKovo } from './install-behind.mjs'
import {
  diagnoseOutOfMemory,
  diagnoseRegistryFault,
  endedText,
  killedNote,
  ranOutOfTime,
  sandboxHost,
  stillStarting,
  stillStartingHint,
  stoppedBeforeBoot,
} from './lab-boot-diagnostics.mjs'
import { EGRESS_SERVICE, readOverride, TRUST_SERVICE } from './lab-egress.mjs'
import { emulateFault, runsKovoEmulate } from './lab-emulate-layer.mjs'
import { LAB_UP_ARGS } from './lab-engine.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { cannotRun, healthAnswersText, lastHealthAnswer } from './lab-health-check.mjs'
import { isInEveryLab } from './lab-helpers.mjs'
import { boundedLogTail, lastLine, output } from './lab-network.mjs'
import {
  completedOneShot, labelledOneShots, oneShotOutcome, oneShotServices, oneShotsToRefill, statesOfStart, withHandedOnWaits,
} from './lab-oneshot.mjs'
import { scrubLabSecrets } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { leadsOut, mountMarks, savedMeanwhile } from './lab-saved-files.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'
import { createApart, emptyAgain } from './lab-shared-volumes.mjs'
import { signInContainers } from './lab-sign-in-services.mjs'
import { calledReadyTooEarly, logsOfStart } from './lab-start-logs.mjs'
import { diagnoseSupabaseStart } from './lab-supabase.mjs'
import { migrationFacts } from './lab-supabase-migrations.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { dockerFailure, parseComposePs } from './stack.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./install-behind.mjs').InstallCtx} InstallCtx
 * @typedef {'boot' | 'restart'} UpAttempt
 * @typedef {{ attempt: UpAttempt, home: string, repo: string, shown: string, model: { services: Record<string, any> },
 *   override: string, lab: import('./lab-egress.mjs').LabCompose, up: import('./lab-egress.mjs').LabComposeResult, saved: string | null,
 *   waitedMs: number | null, boot: import('./lab-boot-diagnostics.mjs').BootStops, secrets: import('./lab-boot.mjs').LabBootSecrets,
 *   signIn: { kind: string }, supabase: Exclude<import('./lab-supabase-config.mjs').LabSupabase, { kind: 'invalid' }> }} FailedUp
 *   `shown`: the lab file's repo-relative path; `model`: the lab file's own services, without the ones Kovo's `override` adds;
 *   `saved`, `waitedMs`: as {@link bringLabUp} gives them
 * @typedef {{ stage: 'start' | 'health', fixBy: import('./lab-boot-diagnostics.mjs').LabBootFixBy,
 *   services: import('./lab-boot.mjs').FailedLabService[], hint: string, fixes: import('./lab-network.mjs').KovoFix[],
 *   known: boolean }} UpDiagnosis `known`: false when only the services' own logs can say more
 */

/**
 * Start the lab's containers and wait for them, always in the lab file's order. A boot runs every one-shot but the seeds that
 * run once per lab data and are done (`lab-seed-once.mjs`); a restart leaves
 * the finished ones alone (a plain `up` would run a seed again on the data it already seeded), unless data kept in memory was
 * emptied since ({@link oneShotsToRefill}).
 *
 * `compose up --wait` can report a one-shot that exited 0 as a failure, and then gives up on containers it was starting. So
 * what is left is started again without the one-shots that are done, as long as another one got done since the last call.
 *
 * Services that share a new volume are created one after another (`lab-shared-volumes.mjs`). When two collide in one all the same,
 * nothing has started yet: Kovo empties the volume and starts once more. A creation that fails there for another reason ends the
 * start, and the new volumes it was filling go, so that the next start fills them from the beginning.
 *
 * Docker refuses a container when a file it mounts is saved at that moment (`lab-saved-files.mjs`). Then Kovo starts what is left again,
 * without the one-shots that are done, for as long as the file was saved meanwhile and the lab has time. After a refusal nothing is
 * started again when a path leads out of the app by then.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx
 * @param {{ attempt: UpAttempt, engine: import('./lab-network.mjs').LabEngine,
 *   boot: import('./lab-boot-diagnostics.mjs').BootStops, lab: import('./lab-egress.mjs').LabCompose, override: string,
 *   deadline: number, model: import('./lab-oneshot.mjs').OneShotModel, recreate: boolean, seeded: Set<string>,
 *   place: import('./lab-saved-files.mjs').Place }} start `model`: with the services
 *   Kovo's `override` adds, when any service is a one-shot; `recreate`: the lab's networks were made anew, so every container
 *   is too (its volumes stay), and every one-shot runs as on a boot: what a seed left outside a volume is gone; `seeded`: the
 *   seeds not to run again (`settleOnceSeeds`)
 * @returns {Promise<{ kind: 'up', refilled: boolean, doubts: import('./lab-oneshot.mjs').RefillDoubt[] }
 *   | { kind: 'failed', up: import('./lab-egress.mjs').LabComposeResult, saved: string | null, halfFilled: string[],
 *     waitedMs: number | null }>} `up`: the compose call that failed; `saved`: the file that was saved again and again until the
 *   lab had no time left, when that alone is why; `waitedMs`: how long this waited, when the time ran out, else null;
 *   `halfFilled`: new volumes that may hold a part of their files and that Kovo could not remove (`halfFilledNote`);
 *   `refilled`: finished one-shots ran again to fill data a stop had emptied; `doubts`: stores they did not fill again
 */
export async function bringLabUp(ctx, start) {
  const { attempt, engine, boot, lab, override, deadline, model, recreate, seeded, place } = start
  const begunAt = ctx.now()
  /**
   * How a start ends that failed. @param {import('./lab-egress.mjs').LabComposeResult} up
   * @param {{ saved: string | null, halfFilled: string[] }} [why]
   */
  const failedWith = (up, { saved, halfFilled } = { saved: null, halfFilled: [] }) => {
    const now = ctx.now()
    const waitedMs = ranOutOfTime(up.stderr) || now >= deadline ? now - begunAt : null
    return { kind: /** @type {const} */ ('failed'), up, saved, halfFilled, waitedMs }
  }
  const oneShots = oneShotServices(model)
  const labelled = labelledOneShots(model)
  const declared = Object.keys(model.services ?? {})
  const refusable = { services: model.services ?? {}, volumes: model.volumes ?? {} }
  const compose = (args, input) => lab(['-f', '-', ...args], { input: Buffer.from(input), model: refusable })
  /** `up` of these services alone, in order: `--no-deps` keeps compose from starting the others. */
  const upOnly = (args, names) => compose([...args, '--no-deps', ...names], withHandedOnWaits(override, model, names))
  const all = attempt === 'boot' ? [...LAB_UP_ARGS, '--remove-orphans'] : [...LAB_UP_ARGS]
  /** Everything but the seeds that are done, Kovo's own services too: a boot's `model` lacks those only the override has. */
  const added = readOverride(override).services
  const every = new Set([...declared, ...Object.keys(added)])
  let starting = [...every].filter(name => !seeded.has(name)).sort()
  const upWithout = (/** @type {string[]} */ args) => (seeded.size === 0 ? compose(args, override) : upOnly(args, starting))
  let first = () => upWithout(all)
  let refilled = false
  /** @type {import('./lab-oneshot.mjs').RefillDoubt[]} */
  let doubts = []
  let finished = new Set(seeded)
  if (recreate) {
    first = () => upWithout([...all, '--force-recreate'])
    refilled = attempt === 'restart' && declared.some(name => name !== TRUST_SERVICE && oneShots.has(name) && !seeded.has(name))
  } else if (attempt === 'restart' && declared.some(name => oneShots.has(name))) {
    const ps = await lab(PS_ARGS)
    // Without the states Kovo cannot tell a finished seed: never run one again on a guess.
    if (ps.code !== 0) return failedWith(ps)
    const before = parseComposePs(ps.stdout)
    // Should this restart fail before the seed runs, its old end is still before the emptied service's start, so the next
    // one runs it.
    const refill = await oneShotsToRefill(engine, boot.project, model)
    if (refill.kind === 'unknown') return failedWith({ ...refill.said, refused: { kind: 'none', port: null } })
    refilled = refill.services.length > 0
    doubts = refill.doubts
    const unfinished = new Set(before.filter(s => !completedOneShot(s, oneShots)).map(s => s.service))
    for (const name of refill.services) unfinished.add(name)
    finished = new Set([...seeded, ...before.map(s => s.service).filter(name => !unfinished.has(name))])
    if (finished.size > 0) {
      starting = declared.filter(name => !finished.has(name)).sort()
      first = () => upOnly(LAB_UP_ARGS, starting)
    }
  }
  const unawaited = new Set([...labelled].filter(name => !declared.some(s => Object.hasOwn(model.services?.[s]?.depends_on ?? {}, name))))
  const needs = (/** @type {string} */ name) => Object.keys({ ...model.services?.[name]?.depends_on, ...added[name]?.depends_on })
  // Like the `up` that follows: a container of a service that is no longer in the lab file can hold a name that a new one needs.
  const orphans = attempt === 'boot' ? ['--remove-orphans'] : []
  const create = (/** @type {string[]} */ names) => upOnly(['up', '--no-start', '--no-build', ...orphans], names)
  /** @type {import('./lab-saved-files.mjs').MountMarks} */
  let marks = new Map()
  const startAll = async () => {
    const apart = await createApart(engine, { project: boot.project, model, needs, starting, create })
    if (apart.kind === 'failed') return apart
    marks = mountMarks(refusable, place)
    return { kind: /** @type {const} */ ('started'), up: await first() }
  }
  /** Start these alone, for as long as the lab still has. */
  const startOnly = (/** @type {string[]} */ names) => {
    const seconds = String(Math.max(1, Math.ceil((deadline - ctx.now()) / 1000)))
    marks = mountMarks(refusable, place)
    return upOnly(['up', '-d', '--no-build', '--wait', '--wait-timeout', seconds], names)
  }
  let begun = await startAll()
  const { refused } = begun.up
  if (refused?.kind === 'refused' && refused.collidedIn !== null && (await emptyAgain(ctx, engine, refused.collidedIn, deadline)))
    begun = await startAll()
  // Never because of a saved file: Docker looks for what a container mounts below a volume only when it starts.
  if (begun.kind === 'failed') {
    const halfFilled = []
    for (const volume of begun.filling) if (!(await emptyAgain(ctx, engine, volume, deadline))) halfFilled.push(volume)
    // The creation is why, however long it took.
    return { ...failedWith(begun.up, { saved: null, halfFilled }), waitedMs: null }
  }
  let { up } = begun
  for (let done = 0; up.code !== 0; ) {
    if (up.refused?.kind === 'refused' && leadsOut(refusable, place)) return failedWith(up)
    const saved = savedMeanwhile(up.refused, marks, refusable, place)
    if (saved !== null && ctx.now() >= deadline) return failedWith(up, { saved, halfFilled: [] })
    const read = await readServiceStates(lab)
    // Without the states Kovo cannot tell a finished seed: never run one again on a guess.
    if (read.kind === 'unknown') return failedWith(up)
    const states = read.states.some(s => oneShots.has(s.service)) ? await statesOfStart(engine, boot, read.states, finished) : read.states
    const outcome = oneShotOutcome(states, oneShots, unawaited)
    const ended = new Set(states.filter(s => completedOneShot(s, oneShots)).map(s => s.service))
    const doneNow = ended.size
    if (saved !== null) {
      done = doneNow
      up = await startOnly(starting.filter(name => !ended.has(name)))
      continue
    }
    if (outcome.kind === 'failed' || doneNow <= done) return failedWith(up)
    done = doneNow
    // A declared service without a container is why `up` failed: name it too, so the next call fails on it as well.
    const missing = declared.filter(name => !labelled.has(name) && !seeded.has(name) && !states.some(s => s.service === name))
    const waitFor = [...new Set([...outcome.waitFor, ...missing])].sort()
    up = await startOnly(waitFor)
  }
  return { kind: 'up', refilled, doubts }
}

/** @type {Record<UpAttempt, { again: string, retry: string }>} */
const WORDS = {
  boot: { again: '', retry: 'then retry' },
  restart: { again: ' again', retry: 'then run `kovo lab boot --json`' },
}

/**
 * @param {InstallCtx} ctx @param {import('./lab-network.mjs').LabEngine} engine @param {FailedUp} failure @returns {Promise<UpDiagnosis>}
 */
export async function diagnoseFailedUp(ctx, engine, failure) {
  const { attempt, home, repo, shown, model, override, lab, up, saved, waitedMs, boot, secrets, signIn, supabase } = failure
  const { again, retry } = WORDS[attempt]
  logFailedUp(failure)
  /** @returns {UpDiagnosis} */
  const known = (stage, fixBy, services, hint, fixes = []) => ({ stage, fixBy, services, hint, fixes, known: true })
  const limited = await cpuLimitsRefused(engine, model)
  if (limited.length > 0) {
    const down = limited.map(name => ({ name, healthy: false, logTail: boundedLogTail(up.stderr) }))
    const sets = limited.length === 1 ? 'sets' : 'set'
    const hint = `The lab did not start${again}: ${limited.join(', ')} ${sets} a CPU limit in ${shown}, and the Docker engine ` +
      `reports that it cannot limit: ${limitNames(['cpu'])}. This is not a mistake in the lab file: change nothing there. Run ` +
      `\`kovo setup --json\`, which fixes this or says what this computer is missing, ${retry}.`
    return known('start', 'kovo', down, hint, [{ text: 'Let Docker limit containers', command: 'kovo setup --json' }])
  }
  const outOfMemory = (texts, stops) => diagnoseOutOfMemory(engine, { what: 'The lab', texts, boot: stops, host: sandboxHost(home) })

  // Docker refused one container: compose stopped there, so every other container's state says nothing about why.
  const { refused } = up
  if (refused.kind === 'refused') {
    const down = refused.services.map(name => ({ name, healthy: false, logTail: boundedLogTail(up.stderr) }))
    const oom = await outOfMemory([refused.error], null)
    if (oom.kind === 'out_of_memory') return known('start', oom.fixBy, down, oom.hint)
    const names = refused.services.join(' or ')
    if (refused.collidedIn !== null) {
      const hint = `The lab did not start${again}: Docker was filling the new volume ${refused.collidedIn} for two containers at the ` +
        `same time, they got in each other's way, and Docker refused ${names}. That is a fault in Docker which usually passes, not a ` +
        `mistake in the lab file: change nothing there. ${tryThenUpdate(ctx, retry)} If the app then misses files that are in its ` +
        'image, run `kovo lab down --json` (it deletes the lab\'s data) and boot again.'
      return known('start', 'kovo', down, hint)
    }
    if (saved !== null) {
      const hint = `The lab did not start${again}: ${saved} was saved again each time Docker started ${names}, until the time for a ` +
        'start was over, and Docker cannot mount a file that is replaced at that moment. That is not a mistake in the lab file: change nothing ' +
        `there. Stop what writes ${saved}, then run \`kovo lab boot --json\` again. Kovo stopped nothing that still runs.`
      return known('start', 'kovo', down, hint)
    }
    const said = dockerFailure(`Creating or starting the container of ${names}`, { code: up.code, stderr: refused.error }).message
    if (refused.services.some(name => Object.hasOwn(model.services, name)))
      return known('start', 'compose_file', down, `${said} Fix ${names} in ${shown}, ${retry}.`)
    const port = refused.services.includes(EGRESS_SERVICE) ? refused.port : null
    if (port !== null) {
      if (Number(port.published) === engine.kovoPort) {
        const hint = `The lab did not start${again}: ${port.service} publishes port ${port.published} in ${shown}, and Kovo itself has ` +
          'that port on this computer, for its dashboard. Publish another one there, such as ' +
          `${portBeside(engine.kovoPort)}, and leave the port inside the container as it is, ${retry}.`
        return known('start', 'compose_file', down, hint)
      }
      const hint = `${said} ${port.service} publishes port ${port.published} in ${shown}, and Docker could not open it on this ` +
        `computer: publish another port there, or stop what uses this one, ${retry}.`
      return known('start', 'compose_file', down, hint)
    }
    const own = `${said} Kovo adds ${names} to the lab, so this is not your lab file. ${tryThenUpdate(ctx, retry)}`
    return known('start', 'kovo', down, own)
  }
  const states = await serviceStates(lab)
  const logTailOf = await logsOfStart(engine, boot, lab)
  const hidden = [...secrets.lab.map(s => ({ ...s, from: LAB_ENV_FILE })), ...secrets.clerk.map(s => ({ ...s, from: secrets.clerkFrom }))]
  const checkOf = (/** @type {string} */ id) => lastHealthAnswer(engine, id, labSecretScrub(hidden))
  const services = await failedServices(logTailOf, checkOf, model, states, up)
  /** The log of a service only Kovo's override defines. */
  const ownLogTail = name => logTailOf(name, Buffer.from(override))
  const ext = states.find(s => s.service === LAB_EXT_SERVICE)
  const extStopped = ext !== undefined && ext.state !== 'running' && ext.state !== 'created'
  if (ext?.health === 'unhealthy' || (extStopped && !(await stoppedBeforeBoot(engine, boot, LAB_EXT_SERVICE)))) {
    const logTail = await ownLogTail(LAB_EXT_SERVICE)
    const down = [{ name: LAB_EXT_SERVICE, healthy: false, logTail }]
    // All the lab file gives it is `signIn`, and the check of its settings names the value by its path.
    if (!logTail.some(line => line.includes('signIn')))
      return known('start', 'kovo', down, kovoFault(ctx, "Kovo's mail catcher and sign-in provider", `did not start${again}`, retry))
    const hint = "Kovo's mail catcher and sign-in provider did not start. If its log tail names a value of `signIn` in " +
      `.kovo/lab.json, fix that, ${retry}. If not: ${tryThenUpdate(ctx, retry)}`
    return known('start', signIn.kind === 'on' ? 'compose_file' : 'kovo', down, hint)
  }
  const unhealthy = states.some(s => s.health === 'unhealthy')
  const stage = unhealthy ? 'health' : 'start'
  const oom = await outOfMemory([output(up), ...services.map(s => s.logTail.join('\n'))], boot)
  if (oom.kind === 'out_of_memory') return known(stage, oom.fixBy, services, oom.hint)
  /** One of Kovo's own containers when it failed in this start, with its log. @param {string} name */
  const ownFailure = async name => {
    const state = states.find(s => s.service === name)
    if (state === undefined || !helperFailed(state) || (await stoppedBeforeBoot(engine, boot, name))) return null
    return { state, down: [{ name, healthy: false, logTail: await ownLogTail(name) }] }
  }
  const signInFailures = []
  for (const container of signInContainers()) {
    const failed = await ownFailure(container.name)
    if (failed !== null) signInFailures.push({ ...container, ...failed })
  }
  // Before the containers are judged: one says it itself, and what it ends with may still be starting then.
  for (const { down, mistake } of signInFailures) {
    const said = mistake === null ? null : mistake(down[0].logTail, { again, retry })
    if (said !== null) return known('start', 'compose_file', down, said)
  }
  const ownFault = (what, down) => known('start', 'kovo', down, kovoFault(ctx, what, `did not start${again}`, retry))
  for (const [name, what] of OWN_HELPERS) {
    const failed = await ownFailure(name)
    if (failed !== null) return ownFault(what, failed.down)
  }
  // A container before the one that waits for it and ends with it.
  const inOrder = [...signInFailures.filter(f => f.endsWith === null), ...signInFailures.filter(f => f.endsWith !== null)]
  for (const { name, failing, state, down } of inOrder) {
    // One that ended while what it ends with was only still starting ended by itself.
    const isOnlyStarting = state.state === 'running' && state.health === 'starting'
    if (isOnlyStarting && signInFailures.some(other => other.endsWith === name && STOPPED.has(other.state.state))) continue
    return ownFault(failing, down)
  }
  for (const state of states.filter(s => runsKovoEmulate(model.services[s.service]) && helperFailed(s))) {
    const name = state.service
    if (await stoppedBeforeBoot(engine, boot, name)) continue
    const down = services.filter(s => s.name === name)
    const blame = blameFake(ctx, state, down.flatMap(s => s.logTail), { did: `did not start${again}`, shown, retry })
    return known(stage, blame.fixBy, down, blame.hint)
  }
  const stack = await diagnoseSupabaseStart(ctx, states, ownLogTail, () => migrationFacts(repo, supabase))
  if (stack.kind === 'failed')
    return known('start', stack.fixBy, [{ name: stack.service, healthy: false, logTail: stack.logTail }], stack.hint, stack.fixes)
  const early = await calledReadyTooEarly(engine, { model, shown, retry, states, services })
  if (early.kind === 'refused') return known(stage, 'compose_file', services, early.hint)
  // Images without a `build:` are pulled by `compose up` itself.
  const fault = unhealthy ? null : diagnoseRegistryFault('Starting the lab', up.stderr)
  if (fault?.kind === 'network') return known('start', 'network', services, fault.hint)
  const slow = await stillStarting(engine, boot, { model, added: readOverride(override), states })
  const stuck = slow.kind === 'starting' ? services.filter(s => s.check !== undefined && cannotRun(s.check)).map(s => s.name) : []
  if (waitedMs !== null && slow.kind === 'starting' && stuck.length === 0)
    return known(stage, 'kovo', services, stillStartingHint(slow, waitedMs, up), [
      { text: 'Go on with the start: nothing has to change first', command: 'kovo lab boot --json' },
    ])
  const killed = killedNote(oom)
  const ended = slow.kind === 'ended' ? endedText(slow.services) : ''
  // A check that has not passed while its service starts is no fault, unless it cannot run at all and nothing else failed.
  const isCause = (/** @type {string} */ name) =>
    stuck.includes(name) || states.some(s => s.service === name && s.state === 'running' && s.health === 'unhealthy')
  const blamed = services.map(({ check, ...service }) => (check !== undefined && isCause(service.name) ? { ...service, check } : service))
  const checks = healthAnswersText(blamed)
  const hint =
    `The lab did not ${unhealthy ? 'become healthy' : 'start'}${again}: ${lastLine(up)}.${ended}${checks}${killed} ` +
    `${killed === '' ? 'Fix' : 'If the log tails show another error, fix'} ${shown} using ${checks === '' ? '' : 'that and '}the log tails, ` +
    `${retry}.`
  return { stage, fixBy: 'compose_file', services: blamed, hint, fixes: [], known: false }
}

/** Another port than Kovo's own, easy to tell from it. @param {number} port */
const portBeside = port => (port + 10_000 < 65_536 ? port + 10_000 : port - 10_000)

/**
 * What a failure calls the containers that every lab has. `kovo-ext` has a diagnosis of its own, as the Supabase stack does, and the
 * sign-in services say it in their table (`lab-sign-in-services.mjs`).
 */
const OWN_HELPERS = Object.freeze([
  Object.freeze([EGRESS_SERVICE, "Kovo's network gate for the lab"]),
  Object.freeze([TRUST_SERVICE, "Kovo's container that hands the lab its certificates"]),
])

/** Whether a container that must run, or must exit 0 (the trust helper), did not. @param {ReturnType<typeof parseComposePs>[number]} s */
function helperFailed(s) {
  if (s.state === 'running') return s.health === 'unhealthy' || s.health === 'starting'
  if (s.state === 'created') return false
  return !(s.service === TRUST_SERVICE && s.state === 'exited' && s.exitCode === 0)
}

/**
 * A part of Kovo's own failed and Kovo does not know why, so an update is a guess: the same command again comes first.
 * @param {InstallCtx} ctx @param {string} retry
 */
const tryThenUpdate = (ctx, retry) =>
  `Run \`kovo lab boot --json\` again first. If it fails the same way, ${updateKovo(ctx, retry)}.`

/** @param {InstallCtx} ctx @param {string} what @param {string} did e.g. "did not start" @param {string} retry */
const kovoFault = (ctx, what, did, retry) =>
  `${what} ${did}. Its log tail shows the error. This is not a mistake in the lab file: change nothing there. ` +
  tryThenUpdate(ctx, retry)

/**
 * Who fixes a failed container of Kovo's fake-vendor image: the lab file only when what it gave the container is wrong.
 * @param {InstallCtx} ctx @param {ReturnType<typeof parseComposePs>[number]} state @param {string[]} logTail
 * @param {{ did: string, shown: string, retry: string }} words @returns {{ fixBy: 'kovo' | 'compose_file', hint: string }}
 */
function blameFake(ctx, state, logTail, { did, shown, retry }) {
  const name = state.service
  const fault = emulateFault(state, logTail)
  if (fault.kind === 'kovo') return { fixBy: 'kovo', hint: kovoFault(ctx, `Kovo's fake vendor container (${name})`, did, retry) }
  const hint = `The fake vendor container (${name}) ${did}: ${fault.why}. Fix what the lab gives it (the seed ` +
    `.kovo/emulate.config.json, or ${name} in ${shown}), ${retry}.`
  return { fixBy: 'compose_file', hint }
}

/** The compose states of a container that ran and stopped (`restarting`: its restart policy starts it over and over). */
const STOPPED = new Set(['exited', 'restarting', 'dead'])

/**
 * Whether a container of Kovo's fake-vendor image stopped after `compose up` was content with it, which happens when it
 * has no healthcheck. Asked once a later step of a boot or restart failed, before that step's own diagnosis is believed.
 * @param {InstallCtx} ctx @param {import('./lab-network.mjs').LabEngine} engine
 * @param {Pick<FailedUp, 'attempt' | 'home' | 'shown' | 'model' | 'lab' | 'boot'>} started
 * @returns {Promise<{ kind: 'none' } | { kind: 'stopped', fixBy: import('./lab-boot-diagnostics.mjs').LabBootFixBy,
 *   services: import('./lab-boot.mjs').FailedLabService[], hint: string }>}
 */
export async function diagnoseStoppedFake(ctx, engine, { attempt, home, shown, model, lab, boot }) {
  const states = await serviceStates(lab)
  const state = states.find(s => STOPPED.has(s.state) && runsKovoEmulate(model.services[s.service]))
  if (state === undefined) return { kind: 'none' }
  const name = state.service
  const logTail = await (await logsOfStart(engine, boot, lab))(name)
  const services = [{ name, healthy: false, logTail }]
  const what = `Kovo's fake vendor container (${name})`
  const oom = await diagnoseOutOfMemory(engine, { what, texts: [logTail.join('\n')], boot, host: sandboxHost(home) })
  if (oom.kind === 'out_of_memory') return { kind: 'stopped', fixBy: oom.fixBy, services, hint: oom.hint }
  const { again, retry } = WORDS[attempt]
  const { fixBy, hint } = blameFake(ctx, state, logTail, { did: `stopped just after it started${again}`, shown, retry })
  return { kind: 'stopped', services, fixBy, hint: hint + killedNote(oom) }
}

/**
 * The lab file's services with a CPU limit, when the engine itself reports that it has none: Docker refuses to create such a
 * container. It only drops a memory or process limit it cannot apply.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {FailedUp['model']} model @returns {Promise<string[]>}
 */
async function cpuLimitsRefused(engine, model) {
  const asking = Object.keys(model.services).filter(name => {
    const { cpus, deploy } = model.services[name]
    return Number(cpus ?? 0) > 0 || Number(deploy?.resources?.limits?.cpus ?? 0) > 0
  })
  if (asking.length === 0) return []
  const limits = await askEngineLimits(engine.docker)
  return limits.kind === 'off' && limits.off.includes('cpu') ? asking.sort() : []
}

/** Keep the whole output in Kovo's log, without the lab's secrets. @param {FailedUp} failure */
function logFailedUp({ attempt, home, up, secrets }) {
  const said = { kind: 'failed', hint: output(up).trim(), services: [] }
  const { hint } = scrubLabSecrets(scrubLabSecrets(said, secrets.lab, LAB_ENV_FILE), secrets.clerk, secrets.clerkFrom)
  const text = redactText(hint, { max: Number.POSITIVE_INFINITY })
  appendSetupLog(home, `lab ${attempt}: \`docker compose up\` failed (exit ${up.code}):\n${text}`)
}

const PS_ARGS = Object.freeze(['ps', '--all', '--format', 'json'])

/**
 * @typedef {{ kind: 'known', states: ReturnType<typeof parseComposePs> } | { kind: 'unknown', reason: string }} StatesRead
 */

/** How every container of the lab is, for a caller that must not take "no answer" for "no container".
 * @param {import('./lab-egress.mjs').LabCompose} lab @returns {Promise<StatesRead>} */
export async function readServiceStates(lab) {
  const ps = await lab(PS_ARGS)
  if (ps.code !== 0) return { kind: 'unknown', reason: lastLine(ps) }
  try {
    const states = parseComposePs(ps.stdout).sort((a, b) => String(a.service).localeCompare(String(b.service)))
    return { kind: 'known', states }
  } catch (error) {
    return { kind: 'unknown', reason: `\`docker compose ps\` did not answer in JSON (${redactText(String(error))})` }
  }
}

/** The same for a diagnosis, where no answer shows as no container.
 * @param {import('./lab-egress.mjs').LabCompose} lab @returns {Promise<ReturnType<typeof parseComposePs>>} */
export async function serviceStates(lab) {
  const read = await readServiceStates(lab)
  return read.kind === 'known' ? read.states : []
}

/**
 * What a boot that ended without a ready lab says of the containers it has started. They go on running: their state and their logs say
 * what is wrong, and the next boot goes on with them. What must not run, the boot has stopped before this.
 * @param {{ platform: NodeJS.Platform }} ctx @param {import('./lab-egress.mjs').LabCompose} lab @param {string} repo
 */
export async function leftRunning(ctx, lab, repo) {
  const read = await readServiceStates(lab)
  if (read.kind === 'unknown') return ` Kovo could not see what of the lab still runs: ${redactText(read.reason)}.`
  const running = read.states.filter(({ service, state }) =>
    !isInEveryLab(service) && !['created', 'exited', 'dead'].includes(state))
  if (running.length === 0) return ' Nothing of the lab runs now.'
  const names = running.map(({ service }) => service).join(', ')
  const stop = kovoCommand(['lab', 'stop', '--app-folder', repo, '--json'], ctx)
  return ` What runs of the lab goes on running (${names}), for \`kovo lab logs --json\` and for the next boot; \`${stop}\` stops it.`
}

/** Every declared service with its health (a one-shot that exited 0 is done), log tail and the answer of its own check when that failed;
 * the failing compose output when no container exists. */
async function failedServices(logTailOf, checkOf, model, states, up) {
  const oneShots = oneShotServices(model)
  const services = []
  for (const name of Object.keys(model.services).sort()) {
    const state = states.find(s => s.service === name)
    const healthy =
      state !== undefined &&
      ((state.state === 'running' && (state.health === '' || state.health === 'healthy')) || completedOneShot(state, oneShots))
    const check = state === undefined || healthy || state.health === '' ? null : await checkOf(state.id)
    const logTail = state === undefined ? boundedLogTail(up.stderr) : await logTailOf(name)
    services.push({ name, healthy, logTail, ...(check === null ? {} : { check }) })
  }
  return services
}
