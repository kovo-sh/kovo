// Live re-verify of a booted lab. "lab_boot done" is history, not liveness: after a reboot the lab containers have
// exited (or the recreated Kovo server lost its lab network). `labLive` probes the registered origin from inside Kovo
// until it answers, its entry service is gone, or the liveness grace runs out, once what Kovo added to it runs too; `labRestore` brings the recorded compose project back (`compose up -d` with the same alias override), re-joins
// Kovo to its network and probes again, so status/setup never report ready for a dead lab. On the Kovo VM a lab is
// also down when a port it had forwarded to host 127.0.0.1 no longer accepts (a reboot restarts the VM without its
// lab forwards); the restore job publishes the ports again.
import { readFileSync } from 'node:fs'
import { createConnection } from 'node:net'
import { join, resolve } from 'node:path'
import {
  containerNetworks,
  diagnoseReach,
  joinNetwork,
  kovoContainer,
  lastLine,
  probeOrigin,
} from './lab-network.mjs'
import { redactText } from './fix-prompt.mjs'
import {
  engineJoin,
  labAlias,
  labProjectName,
  readLabRecord,
  readyServices,
  unreachableHint,
} from './lab-boot.mjs'
import { blamingDeadEngine, containerStops } from './lab-boot-diagnostics.mjs'
import { LAB_FILE_GONE } from './lab-boot-result.mjs'
import { validateLabCompose } from './lab-compose-validate.mjs'
import { SEED_AGAIN } from './lab-database.mjs'
import { forgetEndedSessions } from './lab-down.mjs'
import { currentOverride, EGRESS_SERVICE, GATE_IMAGE, groupBlockedHosts, readOverride, runtimeEgressReport } from './lab-egress.mjs'
import { dropEndedStarts } from './lab-held-files.mjs'
import { labRunning } from './lab-helpers.mjs'
import { labImageNames, recordingPulls, reviseLabImages } from './lab-image-names.mjs'
import { closeLabToHost, labNetworkNames } from './lab-host-wall.mjs'
import { judgeKeptVolumes } from './lab-kept-volumes.mjs'
import { addressFormOf, askComposeVersion, labHost, labHosts } from './lab-engine.mjs'
import { labFilesOutside } from './lab-file-reads.mjs'
import { clearCopyDue, trackLabWrites } from './lab-files.mjs'
import { foundInFiles, foundRunning, gatewayOf, wrongNamesInLogs, wrongNameWarnings } from './lab-found-again.mjs'
import { gatewayAgain } from './lab-register.mjs'
import { eventsNotTaken } from './lab-sign-in-events.mjs'
import { tellingStops } from './lab-mounted-files.mjs'
import { LAB_MAIL_REPORT } from './lab-ext.mjs'
import { dropLabModel, holdLabModel, mountAppPaths, mountsAsBefore, refusedMount } from './lab-app-mounts.mjs'
import { linkLabExt, prepareLabExt, withCurrentExtImage } from './lab-ext-state.mjs'
import { getOwnImage } from './lab-own-images.mjs'
import { foreignAddresses, foreignRefusal, readNamedLab, recordedLab } from './lab-own-names.mjs'
import { recordReadyLab, takeLabOut } from './lab-copy-gate.mjs'
import { labClerkSecrets, labClerkWiring, noteClerkStarted, storedLabClerk } from './lab-clerk.mjs'
import {
  LAB_FILE, labCompose, labEnvProblem, labPullText, labSecretsToHide, liveKeysText, liveLabKeys, liveModelKeysText, notCoveredReports,
  bootSecrets, readLabManifest, scrubLabSecrets,
} from './lab-repo-config.mjs'
import { labFirestore } from './lab-firebase.mjs'
import { firestoreEmptied, stopHalfFirestore } from './lab-firestore.mjs'
import { proveEmulatorHidden } from './lab-firestore-emulator.mjs'
import { readLabSignIn, signInReports, signInRoutes } from './lab-idp.mjs'
import { awaitLabelledOneShots, labelledOneShots, oneShotsToRefill, runsOneShots } from './lab-oneshot.mjs'
import {
  mintLabSupabase, pullRecordedSupabaseImages, recordsSupabase, supabaseProbe, supabaseReports, SUPABASE_NAME,
} from './lab-supabase.mjs'
import { probeLabSupabase } from './lab-supabase-checks.mjs'
import { readLabSupabase } from './lab-supabase-config.mjs'
import { settleOnceSeeds } from './lab-seed-once.mjs'
import { missingServiceImages, pullServiceImages } from './lab-service-images.mjs'
import { probeSignInService } from './lab-sign-in-checks.mjs'
import {
  checkServicesLab, makeServiceKeys, readSignInServices, recordsSignInServices, serviceDownloads, serviceReports,
} from './lab-sign-in-services.mjs'
import { engineTime, logsOfStart } from './lab-start-logs.mjs'
import { setStandingAside, unusualLabFile } from './lab-state.mjs'
import { beginStart, stopRefusedLab } from './lab-stop.mjs'
import { mayKeepLab, mayStartLab } from './lab-shared-names.mjs'
import { halfFilledNote } from './lab-shared-volumes.mjs'
import { probeEmulateCredentials } from './lab-emulate.mjs'
import { lostStandInData } from './lab-stand-in-data.mjs'
import { bringLabUp, diagnoseFailedUp, diagnoseStoppedFake, readServiceStates, serviceStates } from './lab-up-failure.mjs'
import { settleLabVendors } from './lab-vendors.mjs'
import { mayRunHere, placeToStart, startApart } from './nested-labs.mjs'
import { checkLabCompose } from './runtime/docker-tools.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'
import { withAmount } from './terminal-progress.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-boot.mjs').LabBootResult} LabBootResult
 * @typedef {import('./lab-boot.mjs').LabProgress} LabProgress
 * @typedef {{ kind: 'live' } | { kind: 'unrecorded' } | { kind: 'down', reason: string } | { kind: 'part_off', off: string[] }} LabLiveness
 *   `part_off`: the app runs, and these services that Kovo adds to its lab do not, as after a restart of the computer;
 *   `unrecorded`: no lab record for this repo (nothing Kovo could restore): the lab is not known to run, so callers
 *   must never read it as live (setup boots it again, status reports it down)
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} Clock
 * @typedef {Clock & { runner: (command: string, args: string[], options: object) => ReturnType<import('./lab-repo-copy.mjs').GitRunner> }}
 *   RestoreContext
 * @typedef {(port: number) => Promise<boolean>} HostPortOpen true when host 127.0.0.1:`port` accepts a connection
 * @typedef {{ repo: string, labSource: () => Promise<import('./setup-windows.mjs').LabSource>, engine: LabEngine, home: string,
 *   rpc: import('./lab-engine.mjs').LabRpc, onProgress: (progress: LabProgress) => void,
 *   sameApp: import('./lab-folders.mjs').SameApp | null, fetch: typeof fetch }} LabRestoreInput `labSource` puts the
 *   repo where the engine reads it, as for a boot: called only when the engine's copy is older than a write to `.kovo/`
 *   (`lab-files.mjs`) or than a file that changed while Kovo read it; `sameApp`: the user's yes to the folder, as for a boot;
 *   `fetch` asks registries how large a missing image is
 */

/** What a restart reports about images: it builds none (`--no-build`), so nothing was blocked, pulled or learned. */
const NOTHING_BUILT = Object.freeze({
  fixes: [], blockedHosts: [], baseImageRegistries: [], credentialChecks: [], buildHosts: { kind: 'not_built' },
})
/**
 * @typedef {import('./lab-news.mjs').Happened<'lab_data_refilled'>
 *   | import('./lab-news.mjs').FoundAgain<'lab_data_not_refilled'>} RefillWarning
 *   A store that is still empty the next restart finds so again, and a boot fills it
 */
/** What happened is all that this has to say. @param {string} past @returns {Readonly<RefillWarning>} */
const refilled = past => Object.freeze({ code: 'lab_data_refilled', message: past, past })
/** @typedef {import('./lab-news.mjs').FoundAgain<'lab_of_another_kovo'>} OtherKovoWarning */
const REFILLED = refilled('The lab keeps data in memory, which the restart emptied, so its seed ran again and filled it.')
const REFILLED_BY_MOVE = refilled(
  'Kovo gave the lab new networks that cannot reach this computer, so its containers were made anew and its seed ran again.')

/**
 * Why a store that was started since the seed ended was not filled again, and what fills it.
 * @param {import('./lab-oneshot.mjs').RefillDoubt} doubt @returns {RefillWarning}
 */
function notRefilled(doubt) {
  const { service } = doubt
  const why = doubt.kind === 'cannot_tell'
    ? `${service} was started again since the lab's seed filled it, and it has no volume. Kovo cannot tell whether its data is still ` +
      'there, so it did not run the seed again. If test accounts or data are missing'
    : `${service} keeps its data nowhere on disk, so the restart emptied it. Its seed also fills ` +
      `${doubt.left.join(' and ')}, where data is left, so Kovo did not run it again. To fill the lab again`
  return { code: 'lab_data_not_refilled', message: `${why}, run \`${SEED_AGAIN}\`: it runs every seed of the lab again.` }
}
/** The lab comes back as it was booted, which keeps its data, and the user hears how to have it as the file says. @param {string} what @returns {OtherKovoWarning} */
const asBooted = what =>
  ({ code: 'lab_of_another_kovo', message: `${what} It came back as it was booted. ${REBOOT} with that file.` })
const REFILLED_BY_MOUNTS = refilled("Kovo mounts the app's folders into the lab in a way that keeps them inside the app, so its " +
  'containers were made anew and its seed ran again.')
const LAB_BOOT = 'kovo lab boot --json'
const REBOOT = `Run \`${LAB_BOOT}\` to boot the lab again`

/** How long one host port check waits for 127.0.0.1 to accept. */
const HOST_PORT_TIMEOUT_MS = 2_000
/**
 * How long a recorded lab origin may stay unanswered before `labLive` calls it down. Mirror of the registered server
 * budget for the same question (`resolveOriginRestartGraceMs()` default, `src/server/run-safety-budgets.ts`), pinned
 * equal by `tests/cli-lab-boot.test.ts`. One slow `docker exec node` on a busy VM is not a down lab; a lab whose entry
 * service has no running container (e.g. after a reboot) is down without a probe.
 */
export const LAB_LIVENESS_GRACE_MS = 60_000

/**
 * Probe the registered lab origin from inside the Kovo server (retrying within {@link LAB_LIVENESS_GRACE_MS} while its
 * entry service runs, and never past the calling command's `deadline`: an agent's call must not block for a minute;
 * while no container of that service runs, or one that Kovo added to the lab is off, nothing is probed),
 * then one connect to each recorded host port, then whether data its seeds wrote to memory is still there and the app's folders are
 * mounted as this Kovo does it. No side effects. A lab still unanswered at the deadline is down, and
 * setup restores it in a background job.
 * @param {Clock} ctx @param {LabEngine} engine @param {string} home @param {string} repo host repo path
 * @param {HostPortOpen} hostPortOpen @param {number} deadline @returns {Promise<LabLiveness>}
 */
export async function labLive(ctx, engine, home, repo, hostPortOpen, deadline) {
  const record = readLabRecord(home, labProjectName(repo))
  if (record === null || record.origin === '') return { kind: 'unrecorded' }
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'failed') return { kind: 'down', reason: kovo.reason }
  /** @type {import('./lab-network.mjs').ProbeWatch} */
  const watch =
    record.restore === null
      ? { kind: 'none' }
      : { kind: 'service', project: labProjectName(repo), service: record.restore.service }
  // Nothing can answer for a container that does not run, and Docker's name server may take many seconds to say that it has no such name.
  if (record.restore !== null) {
    const running = await labRunning(engine, labProjectName(repo), record.restore)
    if (running.kind === 'app_off') return { kind: 'down', reason: `The ${running.service} container of the lab does not run.` }
    if (running.kind === 'part_off') return running
  }
  const until = Math.min(ctx.now() + LAB_LIVENESS_GRACE_MS, deadline)
  let probe = await probeOrigin(ctx, engine, kovo.id, record.origin, Math.min(ctx.now(), until), watch)
  if (probe.kind !== 'answered' && record.restore !== null && (await isApart(engine, kovo.id, record.restore.network)))
    return { kind: 'down', reason: "Kovo's container is new and not on the lab's network yet, so it cannot reach the app." }
  if (probe.kind !== 'answered') probe = await probeOrigin(ctx, engine, kovo.id, record.origin, until, watch)
  if (probe.kind !== 'answered') return { kind: 'down', reason: probe.reason }
  for (const port of record.hostPorts)
    if (!(await hostPortOpen(port)))
      return { kind: 'down', reason: `The lab port 127.0.0.1:${port} is no longer forwarded from the Kovo VM.` }
  if (record.restore !== null && (await lostSeededData(engine, repo, { origin: record.origin, restore: record.restore })))
    return { kind: 'down', reason: 'Part of the lab was restarted, which emptied the data it keeps in memory.' }
  if (record.restore !== null) {
    const { root, copied, override } = record.restore
    const place = { root, hostRoot: resolve(repo), platform: process.platform, copied }
    const services = Object.keys(readOverride(override).services ?? {})
    if (await mountsAsBefore(engine, { home, project: labProjectName(repo), services, place }))
      return { kind: 'down', reason: "An older Kovo started the lab, and this one mounts the app's folders in another way." }
  }
  return { kind: 'live' }
}

/**
 * Whether Kovo is not on a lab's network, as after an update, which gives it a new container. Waiting for an answer cannot help then:
 * the restore connects it, and checks after that. When the engine does not say, it may be there.
 * @param {LabEngine} engine @param {string} kovoId @param {string} network
 */
async function isApart(engine, kovoId, network) {
  const networks = await containerNetworks(engine, kovoId)
  return networks !== null && Object.keys(networks).length > 0 && !Object.hasOwn(networks, network)
}

/**
 * Whether a lab that answers lost what its seeds wrote: under a `restart:` policy Docker brings the whole lab back after a
 * computer restart, so without this nothing would ever restore it. When compose or the engine does not say, the answer of
 * the app stands. @param {LabEngine} engine @param {string} repo @param {Parameters<typeof recordedLab>[1]} record
 */
async function lostSeededData(engine, repo, record) {
  const project = labProjectName(repo)
  const lab = labCompose(engine, recordedLab(repo, record))
  const config = await lab(['-f', '-', 'config', '--format', 'json'], { input: Buffer.from(record.restore.override) })
  if (config.code !== 0 || config.stdout.trim() === '') return false
  const refill = await oneShotsToRefill(engine, project, JSON.parse(config.stdout))
  return refill.kind === 'known' && refill.services.length > 0
}

/** Production {@link HostPortOpen}: one TCP connect to host 127.0.0.1. @type {HostPortOpen} */
export function loopbackPortOpen(port) {
  return new Promise(resolve => {
    const socket = createConnection({ host: '127.0.0.1', port })
    const done = open => {
      clearTimeout(timer)
      socket.destroy()
      resolve(open)
    }
    const timer = setTimeout(() => done(false), HOST_PORT_TIMEOUT_MS)
    socket.once('connect', () => done(true))
    socket.once('error', () => done(false))
  })
}

/**
 * Restart the recorded lab project and wait until its origin answers inside Kovo again. Like a boot, it proves that the
 * lab's fakes and its Supabase refuse forged credentials, and the result lists the repo's `.kovo/lab.json` external services and
 * carries no `.kovo/.env` value. Like a boot too, a failure while the engine is dead is Kovo's, not the lab file's.
 * @param {RestoreContext} ctx @param {LabRestoreInput} input @returns {Promise<LabBootResult>}
 */
export async function labRestore(ctx, input) {
  const project = labProjectName(input.repo)
  await dropEndedStarts(ctx, input.home, project)
  const repo = resolve(input.repo)
  const at = { home: input.home, repo, otherFolder: /** @type {const} */ ('refuse'), sameApp: input.sameApp }
  try {
    const { result } = await blamingDeadEngine(input.engine, engine =>
      startApart(ctx, { ...at, engine }, ({ reason, fixes }) =>
        ({ kind: 'failed', stage: 'start', fixBy: 'kovo', services: [], hint: reason, ...NOTHING_BUILT, fixes }), () =>
        restoreAndReport(ctx, input)))
    return result
  } finally {
    await dropLabModel(ctx, input.home, project)
  }
}

/**
 * The lab comes back at the address it was started with. A changed `secureAddress` waits for the next boot.
 * @param {LabRestoreInput} input
 */
function recordedNaming({ home, repo }) {
  const project = labProjectName(repo)
  return { project, form: addressFormOf(readLabRecord(home, project)?.origin ?? '') }
}

/** @param {RestoreContext} ctx @param {LabRestoreInput} input @returns {Promise<LabBootResult>} */
async function restoreAndReport(ctx, input) {
  /** @param {string} hint @returns {LabBootResult} */
  const refused = hint => ({ kind: 'failed', stage: 'validate', fixBy: 'compose_file', services: [], hint, ...NOTHING_BUILT })
  const labFile = readLabRecord(input.home, labProjectName(input.repo))?.restore?.composeFile ?? LAB_FILE
  const outside = await labFilesOutside(resolve(input.repo), labFile)
  if (outside !== null) return refused(outside + (await stopRefusedLab(ctx, input.engine, input.home, labProjectName(input.repo))))
  const liveKeys = liveKeysText(liveLabKeys(input.repo))
  if (liveKeys !== null) return refused(liveKeys)
  const manifest = readLabManifest(input.repo)
  if (manifest.kind === 'invalid')
    return refused(manifest.reason)
  const signIn = readLabSignIn(input.repo)
  const supabase = readLabSupabase(input.repo, signIn, labHosts(recordedNaming(input), SUPABASE_NAME))
  if (supabase.kind === 'invalid') return refused(supabase.reason)
  const standing = readSignInServices(input.repo)
  if (standing.kind === 'invalid') return refused(standing.reason)
  const signInServices = standing.services
  const envProblem = labEnvProblem(input.repo)
  if (envProblem !== null) return refused(envProblem)
  // Before `compose up` reads `.kovo/.env`: a public default put there since the boot is replaced, never run.
  const copyIsDue = trackLabWrites(input.home, labProjectName(input.repo), input.repo)
  mintLabSupabase(input.repo, supabase, ctx.now())
  makeServiceKeys(input.repo, signInServices)
  const vendors = await settleLabVendors(input.repo, args => ctx.runner('git', args, {}))
  // The last write to `.kovo/` is behind us: a new writer belongs above this line.
  const copyDue = copyIsDue()
  if (vendors.kind === 'invalid')
    return refused(vendors.reason)
  if (vendors.kind === 'ask') return { kind: 'vendor_choice', reason: vendors.reason, questions: vendors.questions }
  // `compose up` re-reads the lab file: the Clerk keys the boot used again (never a new app).
  const clerk = storedLabClerk({ home: input.home, project: labProjectName(input.repo), repo: input.repo, vendors: vendors.vendors })
  if (clerk.kind === 'failed') return refused(clerk.reason)
  const reports = [
    ...vendors.vendors, LAB_MAIL_REPORT, ...signInReports(signIn), ...supabaseReports(supabase),
    ...serviceReports(signInServices, signInRoutes(signIn), recordedNaming(input).form, supabase.kind === 'on' ? 'supabase' : 'none'),
    ...notCoveredReports(manifest.notCovered),
  ]
  const clerked = labClerkWiring(clerk, reports, manifest.externalServices)
  const running = labClerkSecrets(input.home, labProjectName(input.repo), input.repo)
  const secrets = { lab: labSecretsToHide(input.repo), clerk: [...clerked.secrets, ...running] }
  const { result } = await blamingDeadEngine(input.engine, engine =>
    restoreLab(ctx, { ...input, engine }, { ...clerked, clerk }, { signIn, supabase, signInServices, secrets }, copyDue),
  )
  return scrubLabSecrets(result, bootSecrets(secrets))
}

/**
 * @param {RestoreContext} ctx @param {LabRestoreInput} input
 * @param {ReturnType<typeof labClerkWiring> & { clerk: import('./lab-clerk.mjs').LabClerk }} clerked
 *   the lab's Clerk keys, external services and vendors, with the compose env
 * @param {Pick<import('./lab-up-failure.mjs').FailedUp, 'signIn' | 'supabase' | 'secrets'>
 *   & { signInServices: import('./lab-sign-in-services.mjs').ServiceOn[] }} config
 * @param {boolean} copyDue the engine's copy of the repo is older than `.kovo/`
 * @returns {Promise<LabBootResult>}
 */
async function restoreLab(ctx, input, { clerk, externalServices, vendors, env }, { signIn, supabase, signInServices, secrets }, copyDue) {
  const { engine } = input
  const naming = recordedNaming(input)
  const { project } = naming
  const record = readLabRecord(input.home, project)
  /** Kovo refuses the lab for what it could see or do, so what an earlier start left running stops too. @param {any} result */
  const refuse = async result => ({ ...result, hint: result.hint + (await stopRefusedLab(ctx, engine, input.home, project)) })
  const fail = (stage, fixBy, services, hint) => ({ kind: 'failed', stage, fixBy, services, hint, ...NOTHING_BUILT })
  if (record === null || record.restore === null)
    return fail('start', 'kovo', [], `Kovo has no record of how this lab was started. ${REBOOT}.`)
  const spec = record.restore
  const inRepo = path => engineJoin(spec.root, path.split('/'))
  const stack = recordsSupabase(spec.override, supabase, { origin: record.origin, inRepo })
  if (stack.kind === 'changed') return fail('validate', 'compose_file', [], `${stack.what} ${REBOOT}.`)
  const standing = recordsSignInServices(spec.override, signInServices)
  if (standing.kind === 'changed') return fail('validate', 'compose_file', [], `${standing.what} ${REBOOT}.`)
  const notCopied = ({ reason, remediation }) =>
    ({ ...fail('start', 'kovo', [], redactText(reason)), fixes: normalizeRemediation(remediation) })
  let { copied } = spec
  if (copyDue) {
    const source = await input.labSource()
    if (source.kind === 'blocked') return notCopied(source)
    clearCopyDue(input.home, project)
    copied = source.kind !== 'host'
  }
  const hostRoot = resolve(input.repo)
  const bound = { repo: hostRoot, project, args: spec.args, env }
  // The lab file may have changed since the boot: refuse what a boot refuses, on the same
  // base model a boot checks (without the egress override, whose gate service and out-network are Kovo's own).
  const composePath = join(hostRoot, ...spec.composeFile.split('/'))
  let text
  try {
    text = readFileSync(composePath, 'utf8')
  } catch (error) {
    const unread = `Kovo could not read the lab file ${spec.composeFile}: ${String(error)}.`
    if (!['ENOENT', 'ENOTDIR'].includes(/** @type {any} */ (error)?.code))
      return fail('validate', 'compose_file', [], `${unread} ${REBOOT}.`)
    // Nothing else remembers the name of a lab file that is gone, so the command names it.
    const other = unusualLabFile(input.repo, spec.composeFile)
    const boot = other === null ? LAB_BOOT : kovoCommand(['lab', 'boot', '--compose-file', other, '--json'], ctx)
    return { ...fail('validate', 'compose_file', [], `${unread} ${LAB_FILE_GONE} Else run \`${boot}\`: Kovo says which file to write.`), labFileGone: { boot } }
  }
  const compose = checkLabCompose(await askComposeVersion(engine), ctx.platform)
  if (compose.kind === 'unfit') return fail('validate', 'this_computer', [], compose.hint)
  const starting = { label: 'restarting the lab', step: 1, total: /** @type {number | null} */ (null) }
  const onHelperDownload = (label, amount) => input.onProgress(withAmount({ ...starting, label }, amount))
  const file = await readNamedLab(engine, {
    home: input.home, bound, root: spec.root, composeFile: spec.composeFile, onDownload: onHelperDownload, clock: ctx,
    onWait: label => input.onProgress({ ...starting, label }), copyAgain: input.labSource,
  }, {
    form: naming.form, origin: record.origin, supabase: supabase.kind === 'on', appOf: () => ({ kind: 'app', origin: record.origin }),
  })
  if (file.kind === 'blocked') return notCopied(file)
  if (file.kind === 'not_ready') return fail('validate', file.fixBy, [], file.hint)
  // Nothing is wrong with the lab, so what runs of it goes on.
  if (file.kind === 'still_changing') return fail('validate', 'this_computer', [], file.hint)
  if (file.kind === 'which_app' || file.kind === 'no_name')
    return fail('validate', 'compose_file', [], file.kind === 'no_name' ? file.hint : file.reason)
  if (file.kind === 'refused') return refuse(fail('validate', file.fixBy, file.services, file.hint))
  const parseModel = normalized => {
    if (normalized.code !== 0) throw new Error(lastLine(normalized))
    return JSON.parse(normalized.stdout)
  }
  let model
  try {
    model = parseModel(file.normalized)
  } catch (error) {
    return fail('validate', 'compose_file', [], `docker compose could not read the recorded lab: ${String(error)}. ${REBOOT}.`)
  }
  const policy = validateLabCompose(model, { root: spec.root, hostRoot, project, text, shown: spec.composeFile })
  if (policy.kind === 'refused') return refuse(fail('validate', 'compose_file', policy.services, policy.hint))
  const liveInModel = liveModelKeysText(model)
  if (liveInModel !== null) return fail('validate', 'compose_file', [], liveInModel)
  const hostOf = (/** @type {string} */ name) => labHost(naming, name)
  const inFiles = await foundInFiles(args => ctx.runner('git', args, {}), {
    repo: hostRoot, model, names: file.names, signIn, signInServices, form: naming.form,
  })
  const strict = checkServicesLab(signInServices, model, hostOf)
  if (strict.kind === 'refused') return refuse(fail('validate', 'compose_file', strict.services, strict.hint))
  const foreign = foreignAddresses(model, { repo: hostRoot, naming, composeFile: spec.composeFile, read: file })
  if (foreign.length > 0) {
    const { services, hint } = foreignRefusal(foreign)
    return fail('validate', 'compose_file', services, hint)
  }
  const folder = engineJoin(spec.root, spec.composeFile.split('/').slice(0, -1))
  const held = holdLabModel(engine, input.home, { ...bound, env: { ...env, ...file.names } }, { folder, model, envTexts: file.envTexts })
  const { lab } = held
  const volumes = await judgeKeptVolumes(engine, { project, model, root: spec.root, hostRoot })
  if (volumes.kind === 'refused') return refuse({ ...fail('validate', 'kovo', [], volumes.reason), fixes: volumes.fixes })
  const { probes } = policy.emulate
  const tellers = signInServices.filter(({ entry, on }) => entry.events(on) !== null)
  const proved = 3 + [probes.length > 0, supabase.kind === 'on'].filter(Boolean).length + signInServices.length
  const total = proved + tellers.length
  starting.total = total
  input.onProgress(starting)
  // The lab's mail catcher and sign-in provider keep their records; only their image follows an updated Kovo.
  const ext = await prepareLabExt(engine, project)
  if (ext.kind === 'failed') return fail('start', 'kovo', [], ext.reason)
  // A lab an older Kovo booted: its networks move to today's settings, which the recorded override may not have.
  const recorded = currentOverride(spec.override, services => reviseLabImages(services, model, project))
  const current = withCurrentExtImage(recorded, ext.place.image)
  // A restart around finished one-shots names every other service, so it needs the ones the override adds too.
  let full = model
  try {
    if (runsOneShots(model, current))
      full = parseModel(await lab(['-f', '-', 'config', '--format', 'json'], { input: Buffer.from(current) }))
  } catch (error) {
    return fail('validate', 'compose_file', [], `docker compose could not read how this lab was started: ${String(error)}. ${REBOOT}.`)
  }
  const place = { root: spec.root, hostRoot, platform: process.platform, copied }
  const mounted = await mountAppPaths(engine, held, {
    home: input.home, project, model, override: current, composeFile: spec.composeFile, place, onDownload: onHelperDownload,
  })
  if (mounted.kind === 'not_ready') return fail('start', mounted.fixBy, [], mounted.reason)
  if (mounted.kind === 'refused') return refuse(fail('start', 'kovo', [], mounted.reason))
  const { override } = mounted
  const stdin = { input: Buffer.from(override) }
  const boot = { project, before: await containerStops(engine, project), since: await engineTime(engine) }
  const states = () => readServiceStates(lab)
  const onceSeeds = () => settleOnceSeeds(engine, { home: input.home, project, model, supabase, states })
  /** Stop a restarted lab nobody may scan (its data stays). @returns {Promise<string>} what to add to the reason */
  const stop = async () => {
    // A container that may be the only proof that its seed finished is not removed.
    const end = (await onceSeeds()).kind === 'known' ? ['down', '--remove-orphans'] : ['stop']
    const down = await lab(['-f', '-', ...end], stdin)
    return down.code === 0 ? '' : ` Kovo could not stop it (${lastLine(down)}); run \`kovo lab down --json\` first.`
  }
  const beside = async () => {
    const apart = await mayRunHere(ctx, engine, input.home, hostRoot, input.sameApp)
    return apart.kind === 'free' ? mayStartLab(ctx, engine, input.rpc, input.home, { project, projectId: record.projectId, model }) : apart
  }
  const early = await placeToStart(ctx, engine, input.home, hostRoot, input.sameApp)
  if (early.kind === 'refused') return { ...fail('start', 'kovo', [], early.reason), fixes: early.fixes }
  const alone = await beside()
  if (alone.kind === 'refused') return { ...fail('start', 'kovo', [], alone.reason), fixes: alone.fixes }
  const seeded = await onceSeeds()
  if (seeded.kind !== 'known') return fail('start', seeded.fixBy, [], seeded.reason)
  const toDownload = await missingServiceImages(engine, model, labImageNames(model, project))
  let downloaded = false
  const onDownload = (label, amount) => {
    downloaded = true
    input.onProgress(withAmount({ ...starting, label }, amount))
  }
  const pulled = await pullServiceImages(engine, toDownload, {
    home: input.home, model, shown: spec.composeFile, fetch: input.fetch, told: labPullText(bound),
    onDownload,
  })
  if (pulled.kind === 'failed')
    return fail('start', pulled.fixBy, pulled.services.map(name => ({ name, healthy: false, logTail: pulled.logTail })), pulled.hint)
  // `compose up` would download what Kovo adds to the lab itself, without a word. An older Kovo may have recorded another gate image
  // than the one today's checks run on.
  for (const image of new Set([GATE_IMAGE, readOverride(override).services[EGRESS_SERVICE]?.image ?? GATE_IMAGE])) {
    const gate = await getOwnImage(engine, image, "Kovo's network helper", onDownload)
    if (gate.kind === 'failed') return fail('start', gate.fixBy, [], gate.reason)
  }
  if (supabase.kind === 'on') {
    const ready = await pullRecordedSupabaseImages(engine, override, onDownload)
    if (ready.kind === 'failed')
      return fail('start', ready.fixBy, [{ name: 'supabase images', healthy: false, logTail: ready.logTail }], ready.hint)
  }
  for (const { get } of serviceDownloads(signInServices)) {
    const ready = await get(engine, override, onDownload)
    if (ready.kind === 'failed') return fail('start', ready.fixBy, [], ready.reason)
  }
  const upLab = tellingStops(lab, project, old =>
    input.onProgress(old === null ? starting : { ...starting, label: `${starting.label}: waiting for ${old} to stop` }))
  if (downloaded) input.onProgress(starting)
  // From here on containers change: until the lab is ready again nobody copies it.
  const standsAgain = setStandingAside(input.home, project)
  const uncopied = await takeLabOut(engine, input.home, project)
  if (uncopied.kind === 'held') return fail('start', 'kovo', [], uncopied.reason)
  const here = await placeToStart(ctx, engine, input.home, hostRoot, input.sameApp)
  if (here.kind === 'refused') return { ...fail('start', 'kovo', [], here.reason), fixes: here.fixes }
  const begun = await beginStart(engine, input.home, project, hostRoot, spec.composeFile, here.place)
  if (begun.kind === 'failed') return fail('start', 'kovo', [], redactText(begun.reason))
  await stopHalfFirestore(engine, project, override)
  // The time the lab has to start, as in a boot: a long download, or a private copy that has to end first, uses up none of it.
  const deadline = ctx.now() + file.leftMs
  const closed = await closeLabToHost(ctx, engine, { project, model, lab: upLab, override, deadline })
  // Never leave a restarted lab running with a way around the gate.
  if (closed.kind === 'open') return fail('start', 'kovo', [], closed.reason + (await stop()))
  const moved = closed.kind === 'closed' && closed.moved.kind === 'moved' ? closed.moved : null
  // It never builds: a `build:` service added since the boot fails here (reboot builds it in the gate).
  const started = closed.kind === 'gate_failed'
    ? { kind: /** @type {const} */ ('failed'), up: closed.up, saved: null, halfFilled: [], waitedMs: null }
    : await recordingPulls(engine, input.home, model, () =>
        bringLabUp(ctx, {
          attempt: 'restart', engine, boot, lab: upLab, override, deadline, model: full, recreate: moved !== null || mounted.remade, seeded: seeded.done,
          place,
        }))
  // Written down at once, also when the start failed. If Kovo cannot tell now, the containers are still there to ask again.
  await onceSeeds()
  if (started.kind === 'failed') {
    const { up, saved, waitedMs } = started
    const why = await diagnoseFailedUp(ctx, engine, {
      attempt: 'restart', home: input.home, repo: hostRoot, shown: spec.composeFile, model, override, lab, up, saved, waitedMs, boot,
      secrets, signIn, supabase,
    })
    const result = { ...fail(why.stage, why.fixBy, why.services, why.hint + halfFilledNote(started.halfFilled)), fixes: why.fixes }
    return saved === null && refusedMount(up, mounted.services) ? refuse(result) : result
  }
  noteClerkStarted(input.home, project, clerk)
  input.onProgress({ label: 'reconnecting Kovo to the lab', step: 2, total })
  // Another lab may have started meanwhile: `kovo up` brings all of them back at once. Asked before Kovo joins, so that this
  // lab takes no name from a scan of one that is up already.
  const still = await beside()
  if (still.kind === 'refused') return { ...fail('start', 'kovo', [], still.reason + (await stop())), fixes: still.fixes }
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'failed') return fail('register', 'kovo', [], kovo.reason)
  // A lab of an older Kovo has no link yet, and without it the server takes this lab's containers for another app's.
  const linked = await linkLabExt(engine, kovo.id, project, record.projectId)
  if (linked.kind === 'failed') return fail('register', 'kovo', [], linked.reason)
  // A `kovo lab down` that failed halfway leaves the record, and may have deleted the data.
  const forgot = await forgetEndedSessions(input.rpc, input.home, project, record.projectId)
  if (forgot.kind === 'failed') return fail('register', 'kovo', [], redactText(forgot.reason))
  // A move took Kovo off every network it was on, those of the lab's fakes too.
  const networks = new Map([spec.network, ...(moved?.kovoOn ?? [])].map(name => [name, spec.alias]))
  for (const p of probes)
    if (!networks.has(p.network.name)) networks.set(p.network.name, labAlias(project, p.composeService))
  for (const [network, alias] of networks) {
    const joined = await joinNetwork(engine, kovo.id, network, alias)
    if (joined.kind === 'failed') return fail('register', 'kovo', [], joined.reason)
  }
  const kept = await mayKeepLab(engine, kovo.id, project, beside, stop)
  if (kept.kind === 'refused') return { ...fail('start', 'kovo', [], kept.reason), fixes: kept.fixes }
  const stoppedFake = () =>
    diagnoseStoppedFake(ctx, engine, { attempt: 'restart', home: input.home, shown: spec.composeFile, model, lab, boot })
  const logTail = async service => (await logsOfStart(engine, boot, lab))(service)
  input.onProgress({ label: 'waiting for the app to answer', step: 3, total })
  const watch = { kind: 'service', project, service: spec.service }
  const probe = await probeOrigin(ctx, engine, kovo.id, record.origin, deadline, watch)
  if (probe.kind === 'failed') {
    const fake = await stoppedFake()
    if (fake.kind === 'stopped') return fail('health', fake.fixBy, fake.services, fake.hint)
    const where = { kovoId: kovo.id, project, service: spec.service, network: spec.network, alias: spec.alias }
    const reach = await diagnoseReach(engine, where)
    const { fixBy, hint } = unreachableHint(reach, {
      origin: record.origin,
      service: spec.service,
      port: new URL(record.origin).port || 80,
      reason: probe.reason,
      retry: 'run `kovo lab down --json`, then `kovo lab boot --json`',
    })
    return fail('health', fixBy, [{ name: spec.service, healthy: false, logTail: await logTail(spec.service) }], hint)
  }
  // Nobody waits on a labelled seed: one the restart had to run again may still fail after the app answers.
  const awaited = new Set([...labelledOneShots(model)].filter(name => !seeded.done.has(name)))
  const seeds = await awaitLabelledOneShots(ctx, states, awaited, deadline)
  const settled = await onceSeeds()
  if (settled.kind !== 'known') return fail('start', settled.fixBy, [], settled.reason)
  // The app answers without its fake vendors, but a boot refuses such a lab: left running, it would pass for a live one.
  const fake = await stoppedFake()
  if (fake.kind === 'stopped') return fail('health', fake.fixBy, fake.services, fake.hint + (await stop()))
  if (seeds.kind === 'cannot_tell') return fail('start', 'kovo', [], seeds.reason)
  if (seeds.kind === 'failed') {
    return fail('start', 'compose_file', [{ name: seeds.service, healthy: false, logTail: await logTail(seeds.service) }], seeds.hint)
  }
  /** @type {import('./lab-emulate.mjs').CredentialCheck[]} */
  const credentialChecks = []
  if (probes.length > 0) {
    // The fakes run on the data they kept: what a boot proved of them, this start has to prove again.
    input.onProgress({ label: 'checking that Emulate refuses bogus credentials', step: 4, total })
    const proof = await probeEmulateCredentials(ctx, engine, { kovoId: kovo.id, project, probes, deadline })
    credentialChecks.push(...proof.checks)
    if (proof.kind !== 'refuses_bogus') {
      const name = proof.composeService
      const rows = [{ name, healthy: false, logTail: await logTail(name) }]
      return { ...fail('health', proof.fixBy, rows, `${proof.hint} ${REBOOT}.${await stop()}`), credentialChecks }
    }
  }
  if (supabase.kind === 'on') {
    const step = proved - signInServices.length
    input.onProgress({ label: "checking that the lab's Supabase refuses forged credentials", step, total })
    const proof = await probeLabSupabase(ctx, engine, { kovoId: kovo.id, project, deadline, ...supabaseProbe(input.repo, supabase) })
    credentialChecks.push(...proof.checks)
    // The lab is registered and its app answers, so left running it would pass for a live one.
    if (proof.kind === 'failed')
      return { ...fail('health', proof.fixBy, [], `${redactText(proof.hint)} ${REBOOT}.${await stop()}`), credentialChecks }
  }
  for (const [i, { entry }] of signInServices.entries()) {
    const step = proved - signInServices.length + 1 + i
    input.onProgress({ label: `checking that the lab's ${entry.label} service refuses forged credentials`, step, total })
    const proof = await probeSignInService(ctx, engine, entry, { project, deadline })
    credentialChecks.push(...proof.checks)
    if (proof.kind === 'failed')
      return { ...fail('health', 'kovo', [], `${redactText(proof.hint)} ${REBOOT}.${await stop()}`), credentialChecks }
  }
  const firestore = labFirestore(signInServices)
  if (firestore.kind === 'on') {
    const hidden = await proveEmulatorHidden(ctx, engine, { project, override, networks: labNetworkNames(model), deadline })
    if (hidden.kind !== 'hidden')
      return { ...fail('health', 'kovo', [], `${redactText(hidden.reason)} ${REBOOT}.${await stop()}`), credentialChecks }
  }
  const notTaken = []
  for (const [i, teller] of tellers.entries()) {
    input.onProgress({ label: `telling the app about the accounts of the lab's ${teller.entry.label} service`, step: proved + 1 + i, total })
    notTaken.push(...(await eventsNotTaken(ctx, engine, teller, { project, repo: hostRoot, deadline })))
  }
  const ready = readyServices(await serviceStates(lab))
  // The restored lab runs the egress gate the boot recorded in its override.
  const { attempts, warnings } = await runtimeEgressReport(lab, override)
  const blockedHosts = groupBlockedHosts(attempts, 'ready')
  const lost = await lostStandInData(engine, { project, probes, after: { kind: 'restart', before: boot.before } })
  const emptied = await firestoreEmptied(engine, { project, override, attempt: 'restart', before: boot.before })
  const refilled = started.refilled ? [moved !== null ? REFILLED_BY_MOVE : mounted.remade ? REFILLED_BY_MOUNTS : REFILLED] : []
  const otherKovo = standing.kind === 'cannot_tell' ? [asBooted(standing.what)] : []
  const { origin, projectId } = record
  const gateway = gatewayOf(hostRoot, supabase, firestore, hostOf)
  const running = await foundRunning(ctx, engine, input, {
    home: input.home, kovoId: kovo.id, projectId, repo: hostRoot, clerk, gateway,
    lent: { model, root: spec.root, ...naming, entry: { service: spec.service, network: spec.network, alias: spec.alias, origin } },
    stand: () => gatewayAgain(input.rpc, projectId, gateway),
  })
  const services = { own: Object.keys(model.services), all: Object.keys({ ...model.services, ...readOverride(override).services }) }
  const wrong = naming.form === 'secure' ? await wrongNamesInLogs(engine, { project, boot, lab, ...services }) : ''
  const noCopies = await recordReadyLab(engine, input.home, uncopied, { project, service: spec.service, origin })
  standsAgain()
  const told = [
    ...inFiles, ...running, ...otherKovo, ...refilled, ...started.doubts.map(notRefilled), ...lost, ...emptied, ...notTaken, ...warnings,
    ...noCopies, ...wrongNameWarnings(wrong),
  ]
  return {
    kind: 'ready', origin, projectId, services: ready, externalServices, warnings: told, vendors, ...NOTHING_BUILT, blockedHosts,
    credentialChecks, database: record.database,
  }
}
