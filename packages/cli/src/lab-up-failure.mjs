// Bringing a lab's containers up and deciding whether that worked, for a first boot (`lab-boot.mjs`) and a restart
// (`lab-restore.mjs`) alike (`bringLabUp`), and why it failed (`diagnoseFailedUp`): an engine that cannot apply the CPU limits
// the lab file asks for, the container Docker refused, Kovo's own services, memory, the lab's Supabase, the network, else the lab file. The whole output goes to Kovo's log without the
// lab's secrets; the result carries only its tail.
import { askEngineLimits, limitNames } from './container-limits.mjs'
import { redactText } from './fix-prompt.mjs'
import {
  diagnoseOutOfMemory,
  diagnoseRegistryFault,
  refusedContainer,
  sandboxHost,
  stoppedBeforeBoot,
} from './lab-boot-diagnostics.mjs'
import { TRUST_SERVICE } from './lab-egress.mjs'
import { LAB_UP_ARGS } from './lab-engine.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { boundedLogTail, lastLine, LAB_BOOT_LOG_TAIL_LINES, output } from './lab-network.mjs'
import {
  completedOneShot, labelledOneShots, oneShotOutcome, oneShotServices, oneShotsToRefill, statesOfStart, withHandedOnWaits,
} from './lab-oneshot.mjs'
import { scrubLabSecrets } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { diagnoseSupabaseStart } from './lab-supabase.mjs'
import { skippedMigrations } from './lab-supabase-migrations.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { dockerFailure, parseComposePs } from './stack.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {'boot' | 'restart'} UpAttempt
 * @typedef {{ attempt: UpAttempt, home: string, repo: string, shown: string, model: { services: Record<string, any> },
 *   override: string, lab: import('./lab-egress.mjs').LabCompose, up: RunResult,
 *   boot: import('./lab-boot-diagnostics.mjs').BootStops, secrets: import('./lab-boot.mjs').LabBootSecrets,
 *   signIn: { kind: string }, supabase: Exclude<import('./lab-supabase-config.mjs').LabSupabase, { kind: 'invalid' }> }} FailedUp
 *   `shown`: the lab file's repo-relative path; `model`: the lab file's own services, without the ones Kovo's `override` adds
 * @typedef {{ stage: 'start' | 'health', fixBy: import('./lab-boot-diagnostics.mjs').LabBootFixBy,
 *   services: import('./lab-boot.mjs').FailedLabService[], hint: string, fixes: import('./lab-network.mjs').KovoFix[],
 *   known: boolean }} UpDiagnosis `known`: false when only the services' own logs can say more
 */

/**
 * Start the lab's containers and wait for them, always in the lab file's order. A boot runs every one-shot; a restart leaves
 * the finished ones alone (a plain `up` would run a seed again on the data it already seeded), unless data kept in memory was
 * emptied since ({@link oneShotsToRefill}).
 *
 * `compose up --wait` can report a one-shot that exited 0 as a failure, and then gives up on containers it was starting. So
 * what is left is started again without the one-shots that are done, as long as another one got done since the last call.
 * @param {{ now: () => number }} ctx
 * @param {{ attempt: UpAttempt, engine: import('./lab-network.mjs').LabEngine,
 *   boot: import('./lab-boot-diagnostics.mjs').BootStops, lab: import('./lab-egress.mjs').LabCompose, override: string,
 *   deadline: number, model: import('./lab-oneshot.mjs').OneShotModel, recreate: boolean }} start `model`: with the services
 *   Kovo's `override` adds, when any service is a one-shot; `recreate`: the lab's networks were made anew, so every container
 *   is too (its volumes stay), and every one-shot runs as on a boot: what a seed left outside a volume is gone
 * @returns {Promise<{ kind: 'up', refilled: boolean } | { kind: 'failed', up: RunResult }>} `up`: the compose call that
 *   failed; `refilled`: finished one-shots ran again to fill data a stop had emptied
 */
export async function bringLabUp(ctx, start) {
  const { attempt, engine, boot, lab, override, deadline, model, recreate } = start
  const oneShots = oneShotServices(model)
  const labelled = labelledOneShots(model)
  const declared = Object.keys(model.services ?? {})
  const compose = (args, input) => lab(['-f', '-', ...args], { input: Buffer.from(input) })
  /** `up` of these services alone, in order: `--no-deps` keeps compose from starting the others. */
  const upOnly = (args, names) => compose([...args, '--no-deps', ...names], withHandedOnWaits(override, model, names))
  const all = attempt === 'boot' ? [...LAB_UP_ARGS, '--remove-orphans'] : [...LAB_UP_ARGS]
  let first = () => compose(all, override)
  let refilled = false
  /** @type {Set<string>} */
  let finished = new Set()
  if (recreate) {
    first = () => compose([...all, '--force-recreate'], override)
    refilled = attempt === 'restart' && declared.some(name => name !== TRUST_SERVICE && oneShots.has(name))
  } else if (attempt === 'restart' && declared.some(name => oneShots.has(name))) {
    const ps = await lab(PS_ARGS)
    // Without the states Kovo cannot tell a finished seed: never run one again on a guess.
    if (ps.code !== 0) return { kind: 'failed', up: ps }
    const before = parseComposePs(ps.stdout)
    // Should this restart fail before the seed runs, its old end is still before the emptied service's start, so the next
    // one runs it.
    const refill = await oneShotsToRefill(engine, boot.project, model)
    if (refill.kind === 'unknown') return { kind: 'failed', up: refill.said }
    refilled = refill.services.length > 0
    const unfinished = new Set(before.filter(s => !completedOneShot(s, oneShots)).map(s => s.service))
    for (const name of refill.services) unfinished.add(name)
    finished = new Set(before.map(s => s.service).filter(name => !unfinished.has(name)))
    const left = declared.filter(name => !finished.has(name)).sort()
    if (finished.size > 0) first = () => upOnly(LAB_UP_ARGS, left)
  }
  const unawaited = new Set([...labelled].filter(name => !declared.some(s => Object.hasOwn(model.services?.[s]?.depends_on ?? {}, name))))
  let up = await first()
  for (let done = 0; up.code !== 0; ) {
    const read = await serviceStates(lab)
    const states = read.some(s => oneShots.has(s.service)) ? await statesOfStart(engine, boot, read, finished) : read
    const outcome = oneShotOutcome(states, oneShots, unawaited)
    const doneNow = states.filter(s => completedOneShot(s, oneShots)).length
    if (outcome.kind === 'failed' || doneNow <= done) return { kind: 'failed', up }
    done = doneNow
    // A declared service without a container is why `up` failed: name it too, so the next call fails on it as well.
    const missing = declared.filter(name => !labelled.has(name) && !states.some(s => s.service === name))
    const waitFor = [...new Set([...outcome.waitFor, ...missing])].sort()
    const seconds = String(Math.max(1, Math.ceil((deadline - ctx.now()) / 1000)))
    up = await upOnly(['up', '-d', '--no-build', '--wait', '--wait-timeout', seconds], waitFor)
  }
  return { kind: 'up', refilled }
}

/** @type {Record<UpAttempt, { again: string, retry: string }>} */
const WORDS = {
  boot: { again: '', retry: 'then retry' },
  restart: { again: ' again', retry: 'then run `kovo lab boot --json`' },
}

/**
 * @param {import('./lab-network.mjs').LabEngine} engine @param {FailedUp} failure @returns {Promise<UpDiagnosis>}
 */
export async function diagnoseFailedUp(engine, failure) {
  const { attempt, home, repo, shown, model, override, lab, up, boot, signIn, supabase } = failure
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
  const refused = refusedContainer(up.stderr, boot.project, model)
  if (refused.kind === 'refused') {
    const down = refused.services.map(name => ({ name, healthy: false, logTail: boundedLogTail(up.stderr) }))
    const oom = await outOfMemory([refused.error], null)
    if (oom.kind === 'out_of_memory') return known('start', oom.fixBy, down, oom.hint)
    const names = refused.services.join(' or ')
    const said = dockerFailure(`Creating or starting the container of ${names}`, { code: up.code, stderr: refused.error }).message
    if (refused.services.some(name => Object.hasOwn(model.services, name)))
      return known('start', 'compose_file', down, `${said} Fix ${names} in ${shown}, ${retry}.`)
    const own = `${said} Kovo adds ${names} to the lab, so this is not your lab file: update Kovo with \`kovo setup --json\`, ${retry}.`
    return known('start', 'kovo', down, own)
  }
  const states = await serviceStates(lab)
  const services = await failedServices(lab, model, states, up)
  /** The log of a service only Kovo's override defines. */
  const ownLogTail = async name => {
    const logs = ['-f', '-', 'logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), '--no-color', name]
    return boundedLogTail(output(await lab(logs, { input: Buffer.from(override) })))
  }
  const ext = states.find(s => s.service === LAB_EXT_SERVICE)
  const extStopped = ext !== undefined && ext.state !== 'running' && ext.state !== 'created'
  if (ext?.health === 'unhealthy' || (extStopped && !(await stoppedBeforeBoot(engine, boot, LAB_EXT_SERVICE)))) {
    const hint = "Kovo's mail catcher and sign-in provider did not start. If its log tail names a value of `signIn` in " +
      `.kovo/lab.json, fix that, ${retry}; if not, update Kovo with \`kovo setup --json\`.`
    const down = [{ name: LAB_EXT_SERVICE, healthy: false, logTail: await ownLogTail(LAB_EXT_SERVICE) }]
    return known('start', signIn.kind === 'on' ? 'compose_file' : 'kovo', down, hint)
  }
  const unhealthy = states.some(s => s.health === 'unhealthy')
  const stage = unhealthy ? 'health' : 'start'
  const oom = await outOfMemory([output(up), ...services.map(s => s.logTail.join('\n'))], boot)
  if (oom.kind === 'out_of_memory') return known(stage, oom.fixBy, services, oom.hint)
  const stack = await diagnoseSupabaseStart(states, ownLogTail, () => (supabase.kind === 'on' ? skippedMigrations(repo, supabase) : []))
  if (stack.kind === 'failed')
    return known('start', stack.fixBy, [{ name: stack.service, healthy: false, logTail: stack.logTail }], stack.hint, stack.fixes)
  // Images without a `build:` are pulled by `compose up` itself.
  const fault = unhealthy ? null : diagnoseRegistryFault('Starting the lab', up.stderr)
  if (fault?.kind === 'network') return known('start', 'network', services, fault.hint)
  const hint =
    `The lab did not ${unhealthy ? 'become healthy' : 'start'}${again}: ${lastLine(up)}. ` +
    `Fix ${shown} using the log tails, ${retry}.`
  return { stage, fixBy: 'compose_file', services, hint, fixes: [], known: false }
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

/** @param {import('./lab-egress.mjs').LabCompose} lab @returns {Promise<ReturnType<typeof parseComposePs>>} */
export async function serviceStates(lab) {
  const ps = await lab(PS_ARGS)
  if (ps.code !== 0) return []
  return parseComposePs(ps.stdout).sort((a, b) => String(a.service).localeCompare(String(b.service)))
}

/** Every declared service with its health (a one-shot that exited 0 is done) and log tail; the failing compose output
 * when no container exists. */
async function failedServices(lab, model, states, up) {
  const oneShots = oneShotServices(model)
  const services = []
  for (const name of Object.keys(model.services).sort()) {
    const state = states.find(s => s.service === name)
    const healthy =
      state !== undefined &&
      ((state.state === 'running' && (state.health === '' || state.health === 'healthy')) || completedOneShot(state, oneShots))
    const logs = state === undefined ? null : await lab(['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), '--no-color', name])
    services.push({ name, healthy, logTail: boundedLogTail(logs === null ? up.stderr : output(logs)) })
  }
  return services
}
