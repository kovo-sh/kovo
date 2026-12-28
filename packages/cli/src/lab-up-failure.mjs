// Why a lab's `docker compose up` failed, for a first boot (`lab-boot.mjs`) and a restart (`lab-restore.mjs`) alike: the
// container Docker refused, Kovo's own services, memory, the lab's Supabase, the network, else the lab file. The whole output
// goes to Kovo's log without the lab's secrets; the result carries only its tail.
import { redactText } from './fix-prompt.mjs'
import {
  diagnoseOutOfMemory,
  diagnoseRegistryFault,
  refusedContainer,
  sandboxHost,
  stoppedBeforeBoot,
} from './lab-boot-diagnostics.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { boundedLogTail, lastLine, LAB_BOOT_LOG_TAIL_LINES, output } from './lab-network.mjs'
import { completedOneShot, oneShotServices } from './lab-oneshot.mjs'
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

/** Keep the whole output in Kovo's log, without the lab's secrets. @param {FailedUp} failure */
function logFailedUp({ attempt, home, up, secrets }) {
  const said = { kind: 'failed', hint: output(up).trim(), services: [] }
  const { hint } = scrubLabSecrets(scrubLabSecrets(said, secrets.lab, LAB_ENV_FILE), secrets.clerk, secrets.clerkFrom)
  const text = redactText(hint, { max: Number.POSITIVE_INFINITY })
  appendSetupLog(home, `lab ${attempt}: \`docker compose up\` failed (exit ${up.code}):\n${text}`)
}

/** @param {import('./lab-egress.mjs').LabCompose} lab @returns {Promise<ReturnType<typeof parseComposePs>>} */
export async function serviceStates(lab) {
  const ps = await lab(['ps', '--all', '--format', 'json'])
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
