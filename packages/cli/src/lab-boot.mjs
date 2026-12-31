// `kovo lab boot` (`kovo lab down` lives in `lab-down.mjs`): the host CLI boots the agent-written
// `<repo>/.kovo/lab.compose.yml` on the user's sandbox engine (rootless Docker, the `kovo` WSL distro, Colima) and
// Kovo only tests it. The server's own LabRunner stays refused behind docker-proxy; nothing here loosens that.
//
//   apart     no lab of a folder inside this one, or around it, may run (`nested-labs.mjs`)
//   files     everything Kovo writes to `.kovo/` (`lab-files.mjs`), then the copy of the repo the engine reads, if it needs one
//   validate  the files Compose reads itself (`lab-file-reads.mjs`), `docker compose config --format json` (no blank `KOVO_...`
//             variable, `lab-model.mjs`), then the fail-closed policy (`lab-compose-policy.mjs`). From there on Compose gets the
//             checked model and no longer the lab file, and Docker keeps each mount in the app's folder (`lab-app-mounts.mjs`)
//   build     (`lab-boot-build.mjs`) the engine pulls the Dockerfiles' base images on its normal network
//             (`lab-base-images.mjs`), then
//             `docker compose build <service>` per built service (failures carry that service's build log), with
//             Kovo's buildx builder on a sealed build network (`lab-build.mjs`: package registries and listed hosts
//             only; the first build learns its hosts, `lab-build-hosts.mjs`) reading those images as named build contexts;
//             files in `.kovo/` that a build does not use stay out of its build folder (`lab-build-folder.mjs`)
//   images    download the images services name themselves, before the lab's time to start runs (`lab-service-images.mjs`)
//   stop      the services that mount a file that changed since the last start, or with `--force` all (`lab-mounted-files.mjs`)
//   start     `docker compose up -d --wait` in the lab's own project networks, made internal on fixed subnets
//             (`lab-dns.mjs`): Kovo's egress gate is the only way out and the lab's name server, to hosts listed in
//             `.kovo/lab.json`; the result reports every blocked host
//             the gate starts first, alone, and Kovo proves from each lab network that this computer does not answer
//             there (`lab-host-wall.mjs`); only then does anything of the app start
//             every lab also gets `kovo-ext`, Kovo's mail catcher and sign-in provider (`lab-ext.mjs`), and Kovo's
//             Supabase stack when `.kovo/lab.json` turns it on (`lab-supabase.mjs`)
//   consent   the running Kovo server must carry KOVO_ALLOW_LOCAL_LAB=1 (else enable it once via the CLI overlay)
//   health    attach the Kovo server to the entry service's network (no alias), give the entry service its lab-unique
//             names through a compose override on stdin, and probe the origin from inside the Kovo server
//   emulate   send every Emulate service a random credential Kovo never seeded, from inside the Kovo server; any 2xx
//             fails the boot (`lab-emulate.mjs`: an Emulate that accepts bogus credentials fabricates findings)
//   register  create/update the local-lab Kovo project (origin approved as its seed) and copy the code read-only
//             into `/data/repos/<projectId>/local/<repo>` (`lab-server-copy.mjs`) with `docker cp -`
//
// Lab compose runs with a minimal process env (what the engine CLI needs) plus the repo's own `.env.example` / `.env`
// and the lab's `.kovo/.env` (secrets, never copied or committed) as `--env-file`s, so `${VAR}` in the lab file can
// never pull a host secret into the app. Before validating, `lab-repo-config.mjs` keeps `.kovo/.env` gitignored and
// refuses a committable `.kovo/` file holding one of its values; every failure is scrubbed of those values.
import {
  existsSync,
  readFileSync,
  statSync,
} from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { addNamedAddresses, namedOrigins } from './lab-address.mjs'
import { chooseLabEntry } from './lab-compose-policy.mjs'
import { validateLabCompose } from './lab-compose-validate.mjs'
import {
  blamingDeadEngine,
  containerStops,
  diagnoseOutOfMemory,
  existingLabVolumes,
  killedNote,
  probeFailureHint,
  reusedVolumesNote,
  sandboxHost,
  silentEntryHint,
} from './lab-boot-diagnostics.mjs'
import {
  egressOverride,
  groupBlockedHosts,
  mergeEgressReports,
  runtimeEgressReport,
  withAskers,
} from './lab-egress.mjs'
import { closeLabToHost, labNetworkNames } from './lab-host-wall.mjs'
import { judgeKeptVolumes } from './lab-kept-volumes.mjs'
import { buildHostsNote } from './lab-build-hosts.mjs'
import { appFiles } from './lab-app-files.mjs'
import { dropLabModel, holdLabModel, mountAppPaths, refusedMount } from './lab-app-mounts.mjs'
import { planLabBaseImages } from './lab-base-images.mjs'
import { dropEndedStarts } from './lab-held-files.mjs'
import { labImageNames, recordingPulls, withLabImages } from './lab-image-names.mjs'
import { buildLab } from './lab-boot-build.mjs'
import { engineJoin, unreachableHint } from './lab-boot-reach.mjs'
import { failed } from './lab-boot-result.mjs'
import { planTransparentMode } from './lab-ca.mjs'
import { recordReadyLab, takeLabOut } from './lab-copy-gate.mjs'
import { clerkWebhookProblem, forgottenClerkUsers, noteNewData } from './lab-clerk-events.mjs'
import { clerkSignIn, KOVO_CLERK_KEYS, registerLabSignIn, tellClerkOrigin } from './lab-clerk.mjs'
import { labDatabase, labDataPlaces } from './lab-database.mjs'
import { planLabSubnets, readHostRoutes } from './lab-dns.mjs'
import { forgetEndedSessions } from './lab-down.mjs'
import { LAB_MAIL_REPORT } from './lab-ext.mjs'
import { linkLabExt, prepareLabExt, withLabExt } from './lab-ext-state.mjs'
import { askComposeVersion, labAlias, labHost, labHosts, labProjectName } from './lab-engine.mjs'
import { probeEmulateCredentials, withSeedHash } from './lab-emulate.mjs'
import { aliasesOverride, entryTargets, settleEntry, withLabNames } from './lab-entry.mjs'
import { labFilesOutside } from './lab-file-reads.mjs'
import { oldBetterAuthWarnings } from './lab-installed-library.mjs'
import { clearCopyDue, writeLabFiles } from './lab-files.mjs'
import { readLabModel } from './lab-model.mjs'
import { foreignAddresses, foreignRefusal, labOrigin, readNamedLab, unusedOwnNames } from './lab-own-names.mjs'
import { labMounts, recordLabMounts, startAgain, stopForNewStart, tellingStops } from './lab-mounted-files.mjs'
import {
  consentedKovoContainer,
  diagnoseReach,
  joinNetwork,
  lastLine,
  LAB_PROBE_ATTEMPT_TIMEOUT_MS,
  probeOrigin,
} from './lab-network.mjs'
import { readLabRecord, readUntoldUsers, writeLabRecord } from './lab-record.mjs'
import { changedProjectWarnings, registerLabProject } from './lab-register.mjs'
import {
  checkLabSourcesCommittable,
  labCompose,
  LAB_ENV_FILES,
  labModelSources,
  labPullText,
  liveKeysText,
  liveLabKeys,
  liveModelKeysText,
  notCoveredReports,
  scrubLabSecrets,
  withoutOverriddenVendorKeys,
} from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { awaitLabelledOneShots, labelledOneShots } from './lab-oneshot.mjs'
import { onceSeedProblem, settleOnceSeeds } from './lab-seed-once.mjs'
import { mayKeepLab, mayStartLab } from './lab-shared-names.mjs'
import { halfFilledNote } from './lab-shared-volumes.mjs'
import { copyRepo } from './lab-server-copy.mjs'
import { missingServiceImages, pullServiceImages } from './lab-service-images.mjs'
import { probeSignInService } from './lab-sign-in-checks.mjs'
import { eventsNotTaken } from './lab-sign-in-events.mjs'
import {
  checkServicesLab, serviceDownloads, serviceReports, serviceWarnings, withServiceFiles, withServiceRoutes, withSignInServices,
} from './lab-sign-in-services.mjs'
import { beginStart, stopRefusedLab } from './lab-stop.mjs'
import { calledReadyTooEarly, engineTime, logsOfStart } from './lab-start-logs.mjs'
import { forgetStanding, savedLabEntry, saveLabEntry, wantedLabEntry } from './lab-state.mjs'
import { registerLabVendorRoutes, vendorRoutesRequest } from './lab-vendor-routes.mjs'
import {
  labIssuerHosts, planLabIdp, probeLabIdp, signInAddressProblem, signInReports, signInRoutes, signInWarnings,
} from './lab-idp.mjs'
import { labFirestore } from './lab-firebase.mjs'
import { firestoreEmptied, firestoreGateway, stopHalfFirestore } from './lab-firestore.mjs'
import { gatewayWarnings } from './lab-gateway-accounts.mjs'
import { saveFirestore } from './lab-firestore-save.mjs'
import { EMULATOR_ADDRESS, proveEmulatorHidden } from './lab-firestore-emulator.mjs'
import {
  pullSupabaseImages, supabaseProbe, supabaseReports, withLabSupabase,
  supabaseGateway, withSupabaseCallback,
} from './lab-supabase.mjs'
import { probeLabSupabase } from './lab-supabase-checks.mjs'
import { SUPABASE_DB } from './lab-supabase-names.mjs'
import { lostStandInData, withStandInData } from './lab-stand-in-data.mjs'
import {
  bringLabUp, diagnoseFailedUp, diagnoseStoppedFake, leftRunning, readServiceStates, serviceStates,
} from './lab-up-failure.mjs'
import { checkVendorFakes, fakedVendorHosts, fakeVendorRoutes } from './lab-vendors.mjs'
import { wrongNames, wrongNamesText } from './lab-wrong-names.mjs'
import { mayRunHere, placeToStart, startApart, stopLedElsewhere } from './nested-labs.mjs'
import { listsLabAccounts } from './persona-add-lab-accounts.mjs'
import { checkLabCompose } from './runtime/docker-tools.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'
import { withAmount } from './terminal-progress.mjs'

export {
  boundedLogTail,
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_PROBE_ATTEMPT_TIMEOUT_MS,
  LAB_PROBE_PAUSE_MS,
} from './lab-network.mjs'
export { engineJoin, unreachableHint } from './lab-boot-reach.mjs'
export { labDown, labDownAll } from './lab-down.mjs'
export {
  connectedLabRpc,
  LAB_BOOT_WAIT_MS,
  LAB_COMPOSE_FILE,
  LAB_PROJECT_PREFIX,
  LAB_UP_ARGS,
  labAlias,
  labEngine,
  labHostEnv,
  labProjectName,
  RELAY_LABEL,
} from './lab-engine.mjs'
export { readLabRecord, recordLabHostPorts } from './lab-record.mjs'

/**
 * @typedef {import('./lab-boot-result.mjs').RunResult} RunResult
 * @typedef {import('./lab-boot-result.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-boot-result.mjs').LabBootStage} LabBootStage
 * @typedef {import('./lab-boot-result.mjs').LabBootFixBy} LabBootFixBy
 * @typedef {import('./lab-boot-result.mjs').LabService} LabService
 * @typedef {import('./lab-boot-result.mjs').FailedLabService} FailedLabService
 * @typedef {import('./lab-boot-result.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {import('./lab-boot-result.mjs').ExternalService} ExternalService
 * @typedef {import('./lab-boot-result.mjs').LabWarning} LabWarning
 * @typedef {import('./lab-boot-result.mjs').BlockedHost} BlockedHost
 * @typedef {import('./lab-boot-result.mjs').EgressReport} EgressReport
 * @typedef {import('./lab-boot-result.mjs').BuildHostsReport} BuildHostsReport
 * @typedef {import('./lab-boot-result.mjs').CredentialCheck} CredentialCheck
 * @typedef {import('./lab-boot-result.mjs').LabBootResult} LabBootResult
 * @typedef {import('./lab-boot-result.mjs').LabRpc} LabRpc
 * @typedef {import('./lab-boot-result.mjs').EnableLocalLab} EnableLocalLab
 * @typedef {import('./lab-boot-result.mjs').LabProgress} LabProgress
 * @typedef {import('./lab-boot-result.mjs').LabBootInput} LabBootInput
 * @typedef {import('./lab-boot-result.mjs').LabCtx} LabCtx
 * @typedef {import('./lab-boot-result.mjs').BootSink} BootSink
 * @typedef {import('./lab-boot-result.mjs').LabBootSecrets} LabBootSecrets
 * @typedef {import('./lab-record.mjs').LabRestoreSpec} LabRestoreSpec
 * @typedef {import('./lab-record.mjs').LabRecord} LabRecord
 * @typedef {import('./lab-down.mjs').LabDownResult} LabDownResult
 */

/**
 * Validate, boot, connect, probe and register the repo's lab; no `.kovo/.env` value ever leaves in the result.
 * @param {LabCtx} ctx @param {LabBootInput} input @returns {Promise<LabBootResult>}
 */
export async function labBoot(ctx, input) {
  const project = labProjectName(input.repo)
  await dropEndedStarts(ctx, input.home, project)
  try {
    return await bootAndReport(ctx, input)
  } finally {
    await dropLabModel(ctx, input.home, project)
  }
}

/** @param {LabCtx} ctx @param {LabBootInput} input @returns {Promise<LabBootResult>} */
async function bootAndReport(ctx, input) {
  /** @type {LabBootSecrets} */
  const secrets = { lab: [], clerk: [], clerkFrom: KOVO_CLERK_KEYS }
  /** @type {BootSink} */
  const egress = { reports: [], runtime: null, registries: [], credentialChecks: [], buildHosts: { kind: 'not_built' }, begun: false,
    wrongNames: async () => '' }
  const repo = resolve(ctx.cwd, input.repo)
  const at = { home: input.home, repo, otherFolder: /** @type {const} */ ('start'), sameApp: input.sameApp }
  const { result, stopped } = await blamingDeadEngine(input.engine, engine =>
    startApart(ctx, { ...at, engine }, ({ reason, fixes }) => failed('start', 'kovo', [], reason, fixes), () =>
      bootLab(ctx, { ...input, engine }, secrets, egress)))
  const { buildHosts } = egress
  // A dead engine runs nothing, and the result says so already.
  const asks = result.kind !== 'ready' && egress.begun && !stopped
  const said = result.kind === 'failed' ? result.hint : 'reason' in result ? result.reason : ''
  const elsewhere = asks ? await stopLedElsewhere(ctx, input.engine, input.home, repo, said) : ''
  const left = asks && egress.runtime !== null ? elsewhere + (await leftRunning(ctx, egress.runtime.lab, repo)) : ''
  const note = left + buildHostsNote(buildHosts)
  const wrong = stopped ? '' : await egress.wrongNames()
  if (result.kind === 'needs_human') return { ...result, reason: result.reason + note + (wrong && ` ${wrong}`), buildHosts }
  if (result.kind === 'vendor_choice' || result.kind === 'lab_file_missing') return result
  if (egress.runtime !== null && !stopped) egress.reports.push(await runtimeEgressReport(egress.runtime.lab, egress.runtime.override))
  const { attempts, askers, warnings } = mergeEgressReports(egress.reports)
  const { registries, credentialChecks } = egress
  const grouped = groupBlockedHosts(attempts, result.kind)
  const blockedHosts = result.kind === 'failed' && askers.length > 0 && egress.runtime !== null
    ? withAskers(grouped, askers, await serviceStates(egress.runtime.lab))
    : grouped
  const egressed = { blockedHosts, baseImageRegistries: registries, credentialChecks, buildHosts }
  const reported =
    result.kind === 'ready'
      ? { ...result, ...egressed, warnings: [...result.warnings, ...warnings, ...(wrong === '' ? [] : [wrongNameWarning(wrong)])] }
      : { ...result, ...egressed, hint: result.hint + note }
  const scrubbed = scrubLabSecrets(scrubLabSecrets(reported, secrets.lab, LAB_ENV_FILE), secrets.clerk, secrets.clerkFrom)
  // Not scrubbed: it holds the lab's own names alone, and `.kovo/.env` can have the wrong one as a value.
  return scrubbed.kind === 'failed' && wrong !== '' ? { ...scrubbed, hint: `${scrubbed.hint} ${wrong}` } : scrubbed
}

/** @param {string} message @returns {import('./lab-wrong-names.mjs').WrongNameWarning} */
const wrongNameWarning = message => ({ code: 'secure_name_between_containers', message })

/**
 * @param {LabCtx} ctx @param {LabBootInput} input
 * @param {LabBootSecrets} secrets
 *   filled with the `.kovo/.env` values once read (`lab`) and the Clerk keys compose gets as process env
 * @param {BootSink} egress
 * @returns {Promise<LabBootResult>}
 */
async function bootLab(ctx, input, secrets, egress) {
  const { engine } = input
  /** Kovo refuses the lab for what it could see or do, so what an earlier start left running stops too. @param {LabBootFailure} result */
  const refuse = async result =>
    ({ ...result, hint: result.hint + (await stopRefusedLab(ctx, engine, input.home, labProjectName(repo))) })
  const repo = resolve(ctx.cwd, input.repo)
  const outside = await labFilesOutside(repo, input.composeFile)
  if (outside !== null) {
    const result = failed('validate', 'compose_file', [], outside)
    // A path to no file is a slip, and says nothing about the lab that runs.
    return existsSync(resolve(repo, input.composeFile)) ? refuse(result) : result
  }
  // Before Kovo writes anything, and what runs of the lab goes on: it started with other keys.
  const liveKeys = liveKeysText(liveLabKeys(repo))
  if (liveKeys !== null) return failed('validate', 'compose_file', [], liveKeys)
  const files = await writeLabFiles(ctx, input, secrets)
  if (files.kind === 'refused') return failed('validate', files.fixBy, [], files.hint, files.fixes)
  if (files.kind !== 'written') return files
  // Kovo's last write to `.kovo/` is behind us: only now does the engine get a path to read the repo from. An edit from here on is one
  // that the containers may not have yet.
  const appFilesNow = appFiles(files.repoDir, files.composePath)
  const source = await input.labSource()
  const notCopied = ({ reason, remediation }) => failed('start', 'kovo', [], redactText(reason), normalizeRemediation(remediation))
  if (source.kind === 'blocked') return notCopied(source)
  clearCopyDue(input.home, files.project)
  const labRoot = source.path
  const {
    repoDir, composePath, shown, project, naming, git, signInFile, supabase, signInServices, prepared, vendors, clerk, clerked,
  } = files
  const hostOf = (/** @type {string} */ name) => labHost(naming, name)
  const envFiles = LAB_ENV_FILES.map(file => file.split('/')).filter(segments => {
    const file = join(repoDir, ...segments)
    return existsSync(file) && statSync(file).isFile()
  })
  const envArgs = envFiles.flatMap(segments => ['--env-file', engineJoin(labRoot, segments)])
  const base = ['-p', project, '-f', engineJoin(labRoot, shown.split('/')), ...envArgs]
  const bound = { repo: repoDir, project, args: base, env: clerked.env }
  /** @param {import('./lab-boot-diagnostics.mjs').BootStops | null} boot null: no container of this boot exists yet */
  const outOfMemory = (what, texts, boot) => diagnoseOutOfMemory(engine, { what, texts, boot, host: sandboxHost(input.home) })

  input.onProgress({ label: 'validating the lab file', step: 1, total: null })
  const compose = checkLabCompose(await askComposeVersion(engine), ctx.platform)
  if (compose.kind === 'unfit') return failed('validate', 'this_computer', [], compose.hint)
  const onHelperDownload = (label, amount) => input.onProgress(withAmount({ label, step: 1, total: null }, amount))
  const flags = { service: input.service, port: input.port }
  const chosen = input.service !== null || input.port !== null
  const said = chosen ? flags : savedLabEntry(input.home, project)
  const file = await readNamedLab(engine, {
    home: input.home, bound, root: labRoot, composeFile: shown, onDownload: onHelperDownload, clock: ctx,
    onWait: label => input.onProgress({ label, step: 1, total: null }), copyAgain: input.labSource,
  }, {
    form: naming.form,
    origin: said?.service && said.port ? labOrigin(naming, said) : null,
    supabase: supabase.kind === 'on',
    appOf: model => {
      const entry = chooseLabEntry(model, wantedLabEntry(input.home, project, model, flags))
      if (entry.kind === 'entry') return { kind: 'app', origin: labOrigin(naming, entry) }
      const reason = entry.kind === 'ambiguous' ? entry.reason : 'Say which service and port Kovo should test.'
      return { kind: 'unknown', reason, candidates: entry.candidates }
    },
  })
  if (file.kind === 'blocked') return notCopied(file)
  if (file.kind === 'not_ready') return failed('validate', file.fixBy, [], file.hint)
  // Nothing is wrong with the lab, so what runs of it goes on.
  if (file.kind === 'still_changing') return failed('validate', 'this_computer', [], file.hint)
  if (file.kind === 'which_app')
    return { kind: 'needs_human', reason: file.reason, candidates: file.candidates, buildHosts: { kind: 'not_built' } }
  if (file.kind === 'no_name') return failed('validate', 'compose_file', [], file.hint)
  if (file.kind === 'refused') return refuse(failed('validate', file.fixBy, file.services, file.hint))
  const text = readFileSync(composePath, 'utf8')
  const envPaths = envFiles.map(segments => join(repoDir, ...segments))
  const read = readLabModel(file.normalized, { text, shown, envFiles: envPaths, names: file.names })
  if (read.kind === 'refused') return failed('validate', read.fixBy, read.services, read.hint)
  const { model } = read
  const policy = validateLabCompose(model, { root: labRoot, hostRoot: repoDir, project, text, shown })
  if (policy.kind === 'refused') return refuse(failed('validate', 'compose_file', policy.services, policy.hint))
  const liveInModel = liveModelKeysText(model)
  if (liveInModel !== null) return failed('validate', 'compose_file', [], liveInModel)
  const strict = checkServicesLab(signInServices, model, hostOf)
  if (strict.kind === 'refused') return refuse(failed('validate', 'compose_file', strict.services, strict.hint))
  const misnamed = signInAddressProblem(signInFile, model)
  if (misnamed !== null) return failed('validate', 'compose_file', [], misnamed)
  const foreign = foreignAddresses(model, { repo: repoDir, naming, composeFile: shown, read: file })
  if (foreign.length > 0) {
    const { services, hint } = foreignRefusal(foreign)
    return failed('validate', 'compose_file', services, hint)
  }
  const folder = engineJoin(labRoot, shown.split('/').slice(0, -1))
  const toHold = { ...bound, env: { ...bound.env, ...file.names } }
  const held = holdLabModel(engine, input.home, toHold, { folder, model, envTexts: file.envTexts })
  const { lab } = held
  const keptVolumes = await judgeKeptVolumes(engine, { project, model, root: labRoot, hostRoot: repoDir })
  if (keptVolumes.kind === 'refused') return refuse(failed('validate', 'kovo', [], keptVolumes.reason, keptVolumes.fixes))
  const seedProblem = onceSeedProblem(project, model, supabase)
  if (seedProblem !== null) return failed('validate', 'compose_file', [], seedProblem)
  const hookProblem = clerkWebhookProblem(repoDir, vendors, model)
  if (hookProblem !== null) return failed('validate', 'compose_file', [], hookProblem)
  const { emulate } = policy
  const sidecars = [...new Set(emulate.probes.map(p => p.composeService))]
  const fakes = await checkVendorFakes(repoDir, vendors, emulate.services, git)
  if (fakes.kind === 'invalid') return failed('validate', 'compose_file', [], fakes.reason)
  if (fakes.kind === 'ask') return { kind: 'vendor_choice', reason: fakes.reason, questions: fakes.questions }
  const sources = await checkLabSourcesCommittable(repoDir, git, labModelSources(model, labRoot), shown)
  if (sources.kind === 'refused') return failed('validate', 'compose_file', [], redactText(sources.hint))
  const entry = chooseLabEntry(model, wantedLabEntry(input.home, project, model, flags))
  if (entry.kind === 'ambiguous')
    return { kind: 'needs_human', reason: entry.reason, candidates: entry.candidates, buildHosts: { kind: 'not_built' } }
  const reachable = entryTargets(model, entry.kind === 'entry' ? [entry] : entry.candidates, hostOf)
  if (reachable.kind === 'unreachable') {
    return failed(
      'validate',
      'compose_file',
      [],
      `Service ${reachable.service} is on no lab network, so Kovo cannot reach it. Remove its network_mode / networks override in ${shown}.`,
    )
  }
  const { targets } = reachable
  if (supabase.kind === 'on' && targets.length > 1) {
    const reason = "The lab's Supabase needs the app's address before it starts. Say which service and port Kovo should test."
    const candidates = targets.map(({ service, port }) => ({ service, port }))
    return { kind: 'needs_human', reason, candidates, buildHosts: { kind: 'not_built' } }
  }
  if (chosen && entry.kind === 'entry') saveLabEntry(input.home, project, entry)
  const notShown = [...prepared.secrets, ...secrets.clerk]
  const baseImages = await planLabBaseImages(engine, model, { root: labRoot, hostRoot: repoDir, secrets: notShown })
  if (baseImages.kind === 'refused') return failed('validate', 'compose_file', [], baseImages.reason)

  const builds = Object.keys(model.services)
    .sort()
    .filter(name => model.services[name]?.build)
  const pulls = baseImages.refs.length > 0 ? 1 : 0
  const names = labImageNames(model, project)
  const toDownload = await missingServiceImages(engine, model, names)
  const downloads = toDownload.length > 0 ? 1 : 0
  const tellers = signInServices.filter(({ entry, on }) => entry.events(on) !== null)
  const checks = [emulate.probes.length > 0, signInFile.kind === 'on'].filter(Boolean).length + signInServices.length + tellers.length
  const firestore = labFirestore(signInServices)
  const shared = serviceDownloads(signInServices)
  const total = builds.length + pulls + downloads + 5 + checks + (supabase.kind === 'on' ? 2 : 0) + shared.length
  let step = 1
  const stage = label => {
    const progress = { label, step: ++step, total }
    input.onProgress(progress)
    return progress
  }
  // A faked vendor's hosts route to its sidecar, never out: settle them first, then the hosts the lab may reach.
  const idpRoutes = withServiceRoutes(signInServices, signInRoutes(signInFile))
  const fakedHosts = [...(await fakedVendorHosts(repoDir, vendors)), ...idpRoutes]
  const faked = new Set(fakedHosts.map(f => f.host))
  const externalServices = clerked.externalServices.filter(s => !faked.has(s.host))
  const labNetworks = Object.keys(model.networks ?? {})
  /** @type {import('./lab-own-images.mjs').OnDownload} */
  const onDownload = (label, amount) => input.onProgress(withAmount({ label, step, total }, amount))
  const plan = await planLabSubnets(engine, {
    home: input.home, project, networks: labNetworks, hostRoutes: readHostRoutes, onDownload,
  })
  if (plan.kind === 'failed') return failed(builds.length > 0 ? 'build' : 'start', plan.fixBy, [], plan.reason)
  const toBuild = {
    files, source, lab, model, baseImages, builds, names, sidecars, externalServices, faked, fakedHosts,
    net: plan.subnets.build, composeVersion: compose.version, stage, onDownload, outOfMemory,
  }
  const built = await buildLab(ctx, input, toBuild, secrets, egress)
  if (built.kind === 'failed') return built

  if (supabase.kind === 'on') {
    stage('checking the Supabase images')
    const ready = await pullSupabaseImages(engine, supabase, onDownload)
    if (ready.kind === 'failed')
      return failed('start', ready.fixBy, [{ name: 'supabase images', healthy: false, logTail: ready.logTail }], ready.hint)
  }
  if (toDownload.length > 0) {
    stage('downloading the images of the lab')
    const how = { home: input.home, model, shown, fetch: input.fetch, told: labPullText(bound), onDownload }
    const ready = await pullServiceImages(engine, toDownload, how)
    if (ready.kind === 'failed')
      return failed('start', ready.fixBy, ready.services.map(name => ({ name, healthy: false, logTail: ready.logTail })), ready.hint)
  }
  const starting = stage('starting the lab')
  // Transparent mode: faked vendor hosts resolve inside the lab to the sidecar faking them, over lab-CA HTTPS.
  const appOrigins = targets.map(t => t.origin)
  const idp = signInFile.kind === 'on' ? planLabIdp(repoDir, withSupabaseCallback(signInFile, supabase), appOrigins, file.names) : null
  const extPlace = await prepareLabExt(engine, project)
  if (extPlace.kind === 'failed') return failed('start', 'kovo', [], extPlace.reason)
  const routes = [...(await fakeVendorRoutes(repoDir, vendors, emulate.probes)), ...idpRoutes]
  const appHosts = Object.keys(model.services).map(hostOf)
  const leading = planTransparentMode(input.home, project, routes, ctx.now())
  const around = { appHosts, appOrigins, signIn: signInFile, names: file.names }
  const transparent = withServiceFiles(leading, signInServices, around)
  const own = { origin: targets[0].origin, inRepo: path => engineJoin(labRoot, path.split('/')) }
  const named = withLabNames(aliasesOverride(targets), model, s => labHosts(naming, s))
  const standIns = withStandInData(withSeedHash(withLabImages(named, model, names), repoDir, sidecars), model, sidecars)
  const full = withLabSupabase(standIns, model, supabase, own)
  const aliases = withSignInServices(withLabExt(full.aliases, full.model, extPlace.place, idp), model, signInServices, transparent, hostOf)
  const recorded = egressOverride(aliases, full.model, externalServices, plan.subnets.lab, transparent)
  for (const { what, get } of shared) {
    stage(`checking ${what}`)
    const ready = await get(engine, recorded, onDownload)
    if (ready.kind === 'failed') return failed('start', ready.fixBy, [], ready.reason)
  }
  const place = { root: labRoot, hostRoot: repoDir, platform: process.platform, copied: source.kind !== 'host' }
  const mounted = await mountAppPaths(engine, held, {
    home: input.home, project, model, override: recorded, composeFile: shown, place, onDownload,
  })
  if (mounted.kind === 'not_ready') return failed('start', mounted.fixBy, [], mounted.reason)
  if (mounted.kind === 'refused') return refuse(failed('start', 'kovo', [], mounted.reason))
  const { override } = mounted
  const volumes = await existingLabVolumes(engine, project)
  const before = await containerStops(engine, project)
  let deadline = ctx.now() + file.leftMs
  egress.runtime = { lab, override }
  const states = () => readServiceStates(lab)
  const onceSeeds = () => settleOnceSeeds(engine, { home: input.home, project, model, supabase, states })
  /** Stop a lab that must not run (its data stays). @returns {Promise<string>} what to add to the reason */
  const stop = async () => {
    // A container that may be the only proof that its seed finished is not removed.
    const end = (await onceSeeds()).kind === 'known' ? ['down', '--remove-orphans'] : ['stop']
    const down = await lab(['-f', '-', ...end], { input: Buffer.from(override) })
    return down.code === 0 ? '' : ` Kovo could not stop it (${lastLine(down)}); run \`kovo lab down --json\` first.`
  }
  // The lab record, else the project setup registered (the record is gone after `kovo lab down` or a lost write), else
  // the server's project already seeded with this origin.
  const knownId = readLabRecord(input.home, project)?.projectId ?? input.knownProjectId
  const beside = async () => {
    const apart = await mayRunHere(ctx, engine, input.home, repo, input.sameApp)
    return apart.kind === 'free' ? mayStartLab(ctx, engine, input.rpc, input.home, { project, projectId: knownId, model }) : apart
  }
  const early = await placeToStart(ctx, engine, input.home, repo, input.sameApp)
  if (early.kind === 'refused') return failed('start', 'kovo', [], early.reason, early.fixes)
  const alone = await beside()
  if (alone.kind === 'refused') return failed('start', 'kovo', [], alone.reason, alone.fixes)
  const seeded = await onceSeeds()
  if (seeded.kind !== 'known') return failed('start', seeded.fixBy, [], seeded.reason)
  // From here on containers change: until the lab is ready again nobody copies it.
  forgetStanding(input.home, project)
  const outAt = ctx.now()
  const uncopied = await takeLabOut(engine, input.home, project)
  if (uncopied.kind === 'held') return failed('start', 'kovo', [], uncopied.reason)
  // Waiting for a private copy to end uses up none of the lab's time.
  deadline += ctx.now() - outAt
  // The images took their time, and so can that copy: what is started is what the user said yes to.
  const here = await placeToStart(ctx, engine, input.home, repo, input.sameApp)
  if (here.kind === 'refused') return failed('start', 'kovo', [], here.reason, here.fixes)
  const begun = await beginStart(engine, input.home, project, repo, shown, here.place)
  if (begun.kind === 'failed') return failed('start', 'kovo', [], redactText(begun.reason))
  egress.begun = true
  const mounts = labMounts(full.model, { root: labRoot, repo: repoDir, files: appFilesNow })
  const again = startAgain(input.home, project, full.model, mounts, input.force)
  const sayWaiting = what => input.onProgress({ ...starting, label: `${starting.label}: ${what}` })
  const stopped = await stopForNewStart(lab, override, again, before, sayWaiting)
  if (stopped.kind === 'failed') return failed('start', 'kovo', [], stopped.reason)
  // After that stop: what the old containers said last is not of this start.
  const boot = { project, before, since: await engineTime(engine) }
  if (naming.form === 'secure')
    egress.wrongNames = async () => {
      const tailOf = await logsOfStart(engine, boot, lab)
      const logs = Object.keys(model.services).map(async service => ({ service, lines: await tailOf(service) }))
      return wrongNamesText(wrongNames(project, Object.keys(full.model.services), await Promise.all(logs)))
    }
  const upLab = tellingStops(lab, project, old => (old === null ? input.onProgress(starting) : sayWaiting(`waiting for ${old} to stop`)))
  if (again.kind !== 'none') input.onProgress(starting)
  await stopHalfFirestore(engine, project, override)
  const isNew = noteNewData(input.home, project, repoDir, { volumes, before })
  const closed = await closeLabToHost(ctx, engine, { project, model, lab: upLab, override, deadline })
  // Never leave a lab running with a way around the gate.
  if (closed.kind === 'open') return failed('start', 'kovo', [], closed.reason + (await stop()))
  const started = closed.kind === 'gate_failed'
    ? { kind: /** @type {const} */ ('failed'), up: closed.up, saved: null, halfFilled: [], waitedMs: null }
    : await recordingPulls(engine, input.home, model, () =>
        bringLabUp(ctx, {
          attempt: 'boot', engine, boot, lab: upLab, override, deadline, model: full.model, recreate: closed.moved.kind === 'moved',
          seeded: seeded.done, place,
        }))
  // Written down at once, also when the start failed. If Kovo cannot tell now, the containers are still there to ask again.
  await onceSeeds()
  if (started.kind === 'failed') {
    const { up, saved, waitedMs } = started
    const why = await diagnoseFailedUp(ctx, engine, {
      attempt: 'boot', home: input.home, repo: repoDir, shown, model, override, lab, up, saved, waitedMs, boot, secrets, signIn: signInFile,
      supabase,
    })
    const hint = why.hint + (why.known ? '' : reusedVolumesNote(volumes)) + halfFilledNote(started.halfFilled)
    const result = failed(why.stage, why.fixBy, why.services, hint, why.fixes)
    // A file that was saved leads nowhere else: what runs of the lab goes on.
    return saved === null && refusedMount(up, mounted.services) ? refuse(result) : result
  }

  recordLabMounts(input.home, project, mounts)

  stage('connecting Kovo to the lab')
  // Another lab may have started meanwhile.
  const still = await beside()
  if (still.kind === 'refused') return failed('start', 'kovo', [], still.reason + (await stop()), still.fixes)
  const askedAt = ctx.now()
  const kovo = await consentedKovoContainer(engine, input.enableLocalLab)
  // Turning local labs on restarts Kovo, which may download its images first: that uses up none of the lab's time.
  deadline += ctx.now() - askedAt
  if (kovo.kind === 'failed') return failed('register', 'kovo', [], kovo.reason, kovo.fixes)
  // The entry networks, then any other network an Emulate sidecar answers on (probed after the app answers).
  const networks = new Map(targets.map(t => [t.network.name, t.alias]))
  for (const p of emulate.probes)
    if (!networks.has(p.network.name)) networks.set(p.network.name, labAlias(project, p.composeService))
  for (const [network, alias] of networks) {
    const joined = await joinNetwork(engine, kovo.id, network, alias)
    if (joined.kind === 'failed') return failed('register', 'kovo', [], joined.reason)
  }
  const kept = await mayKeepLab(engine, kovo.id, project, beside, stop)
  if (kept.kind === 'refused') return failed('start', 'kovo', [], kept.reason, kept.fixes)

  /** Why a step after `up` failed when one of Kovo's fakes stopped, else null. @returns {Promise<LabBootResult | null>} */
  const stoppedFake = async () => {
    const fake = await diagnoseStoppedFake(ctx, engine, { attempt: 'boot', home: input.home, shown, model, lab, boot })
    return fake.kind === 'none' ? null : failed('health', fake.fixBy, fake.services, fake.hint)
  }
  /**
   * A stand-in that accepts made-up credentials makes every finding worthless, so its lab does not go on running, as after a restore.
   * One that only gave no clear answer does: its logs say why. @param {CredentialCheck[]} checks @returns {Promise<string>} for the reason
   */
  const stopAccepting = async checks =>
    checks.some(({ result }) => result === 'accepted') ? (await stop()) || ' Kovo stopped the lab; the data in its volumes stays.' : ''

  stage('waiting for the app to answer')
  const logTail = async service => (await logsOfStart(engine, boot, lab))(service)
  /** An app that `up` was content with can end just after, refused by a database that is not there yet. */
  const readyTooEarly = async services => calledReadyTooEarly(engine, {
    model: full.model, shown, retry: 'then retry', states: await serviceStates(lab), services,
  })
  const settled = targets.length === 1 ? null : await settleEntry(ctx, engine, kovo.id, project, targets, deadline)
  if (settled?.kind === 'ambiguous')
    return { kind: 'needs_human', reason: settled.reason, candidates: settled.candidates, buildHosts: { kind: 'not_built' } }
  if (settled?.kind === 'silent') {
    const fake = await stoppedFake()
    if (fake !== null) return fake
    const services = [...new Set(settled.candidates.map(c => c.service))]
    const tails = new Map()
    for (const service of services) tails.set(service, await logTail(service))
    const hint = silentEntryHint(await serviceStates(lab), tails, settled.candidates) + reusedVolumesNote(volumes)
    const failedList = services.map(name => ({ name, healthy: false, logTail: tails.get(name) }))
    const oom = await outOfMemory('The lab', [...tails.values()].map(t => t.join('\n')), boot)
    if (oom.kind === 'out_of_memory') return failed('health', oom.fixBy, failedList, oom.hint)
    const early = await readyTooEarly(failedList)
    return failed('health', 'compose_file', failedList, early.kind === 'refused' ? early.hint : hint + killedNote(oom))
  }
  const { service, port, network, alias, origin } = settled === null ? targets[0] : settled.target
  if (chosen && settled !== null) saveLabEntry(input.home, project, { service, port })
  const probe =
    settled === null
      ? await probeOrigin(ctx, engine, kovo.id, origin, deadline, { kind: 'service', project, service })
      : null
  if (probe?.kind === 'failed') {
    const fake = await stoppedFake()
    if (fake !== null) return fake
    const reach = await diagnoseReach(engine, { kovoId: kovo.id, project, service, network: network.name, alias })
    const unreachable = unreachableHint(reach, {
      origin,
      service,
      port,
      reason: probe.reason,
      retry: 'run `kovo lab down --json`, then `kovo lab boot --json`',
    })
    const tail = await logTail(service)
    const state = (await serviceStates(lab)).find(s => s.service === service)
    const { fixBy, hint } = probeFailureHint(state, tail, { service, origin }, unreachable)
    const oom = await outOfMemory(service, [tail.join('\n')], boot)
    if (oom.kind === 'out_of_memory') return failed('health', oom.fixBy, [{ name: service, healthy: false, logTail: tail }], oom.hint)
    const early = await readyTooEarly([{ name: service, logTail: tail }])
    if (early.kind === 'refused') return failed('health', 'compose_file', [{ name: service, healthy: false, logTail: tail }], early.hint)
    return failed('health', fixBy, [{ name: service, healthy: false, logTail: tail }], hint + killedNote(oom) + reusedVolumesNote(volumes))
  }

  // A labelled seed that signs accounts up through the app runs once the app answers: wait for it to exit.
  const awaited = new Set([...labelledOneShots(model)].filter(name => !seeded.done.has(name)))
  const seeds = await awaitLabelledOneShots(ctx, states, awaited, deadline)
  const nowDone = await onceSeeds()
  if (nowDone.kind !== 'known') return failed('start', nowDone.fixBy, [], nowDone.reason)
  if (seeds.kind === 'cannot_tell') return failed('start', 'kovo', [], seeds.reason)
  if (seeds.kind === 'failed') {
    const services = [{ name: seeds.service, healthy: false, logTail: await logTail(seeds.service) }]
    return (await stoppedFake()) ?? failed('start', 'compose_file', services, seeds.hint)
  }

  if (emulate.probes.length > 0) {
    stage('checking that Emulate refuses bogus credentials')
    const proof = await probeEmulateCredentials(ctx, engine, { kovoId: kovo.id, project, probes: emulate.probes, deadline })
    egress.credentialChecks.push(...proof.checks)
    if (proof.kind !== 'refuses_bogus') {
      const fake = proof.kind === 'unanswered' ? await stoppedFake() : null
      if (fake !== null) return fake
      const name = proof.composeService
      // Before the stop, which removes the containers.
      const services = [{ name, healthy: false, logTail: await logTail(name) }]
      return failed('health', proof.fixBy, services, proof.hint + (await stopAccepting(proof.checks)))
    }
  }

  const entryGate = plan.subnets.lab[network.key].gate
  if (idp !== null) {
    stage('checking that the fake sign-in provider refuses bogus credentials')
    const proof = await probeLabIdp(engine, {
      kovoId: kovo.id, config: idp, gateAddress: entryGate, caPem: transparent.kind === 'on' ? transparent.caPem : null,
      timeoutMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS,
    })
    egress.credentialChecks.push(...proof.checks)
    if (proof.kind === 'failed') return failed('health', 'kovo', [], redactText(proof.reason) + (await stopAccepting(proof.checks)))
  }

  if (supabase.kind === 'on') {
    stage("checking that the lab's Supabase refuses forged credentials")
    const proof = await probeLabSupabase(ctx, engine, { kovoId: kovo.id, project, deadline, ...supabaseProbe(repoDir, supabase) })
    egress.credentialChecks.push(...proof.checks)
    if (proof.kind === 'failed') return failed('health', proof.fixBy, [], redactText(proof.hint) + (await stopAccepting(proof.checks)))
  }

  for (const { entry } of signInServices) {
    stage(`checking that the lab's ${entry.label} service refuses forged credentials`)
    const proof = await probeSignInService(ctx, engine, entry, { project, deadline })
    egress.credentialChecks.push(...proof.checks)
    if (proof.kind === 'failed') return failed('health', 'kovo', [], redactText(proof.hint) + (await stopAccepting(proof.checks)))
  }
  if (firestore.kind === 'on') {
    const hidden = await proveEmulatorHidden(ctx, engine, { project, override, networks: labNetworkNames(model), deadline })
    if (hidden.kind !== 'hidden')
      return failed('health', 'kovo', [], redactText(hidden.reason) + (await stop() || ' Kovo stopped the lab.'))
  }

  const notTaken = []
  for (const teller of tellers) {
    stage(`telling the app about the accounts of the lab's ${teller.entry.label} service`)
    notTaken.push(...(await eventsNotTaken(ctx, engine, teller, { project, repo: repoDir, deadline })))
  }

  stage('registering the lab with Kovo')
  // A project has one gateway, and Supabase's comes first.
  const gateway = supabase.kind === 'off' && firestore.kind === 'on'
    ? firestoreGateway(firestore.projectId, hostOf) : supabaseGateway(repoDir, supabase)
  const lent = { model, root: labRoot, project, form: naming.form, entry: { service, network: network.name, alias, origin } }
  const registered = await registerLabProject(input.rpc, knownId, origin, basename(repoDir), gateway, namedOrigins(lent))
  if (registered.kind === 'failed') return failed('register', 'kovo', [], registered.reason)
  const forgot = await forgetEndedSessions(input.rpc, input.home, project, registered.projectId)
  if (forgot.kind === 'failed') return failed('register', 'kovo', [], redactText(forgot.reason))
  // The lab's Clerk Frontend API is the project's sign-in provider: personas sign in there, Kovo never scans it.
  const signIn = clerkSignIn(clerk)
  if (signIn !== null) {
    const provider = await registerLabSignIn(input.rpc, registered.projectId, signIn)
    if (provider.kind === 'failed') return failed('register', 'kovo', [], redactText(provider.reason))
  }
  const clerkWarnings = await tellClerkOrigin(input.fetch, clerk, origin)
  const database = await labDatabase(engine, input.rpc, {
    project, projectId: registered.projectId, origin, entry: service, model, notApp: sidecars,
    supabaseDb: supabase.kind === 'on' ? SUPABASE_DB : null,
  })
  // Kovo's browsers reach the faked vendor hosts through this gate, as the app does (`lab-vendor-routes.mjs`).
  const visited = {
    ...vendorRoutesRequest(registered.projectId, transparent, entryGate, labIssuerHosts(signInFile)),
    // The sign-in browser loads scripts, styles and fonts from the outside hosts the lab lists.
    listedHosts: externalServices.map(s => s.host),
    // A scan tells its agent; a server that does not know the field ignores it.
    dataStores: labDataPlaces(database),
  }
  const routed = await registerLabVendorRoutes(input.rpc, visited)
  if (routed.kind === 'failed') return failed('register', 'kovo', [], redactText(routed.reason))
  const linked = await linkLabExt(engine, kovo.id, project, registered.projectId)
  if (linked.kind === 'failed') return failed('register', 'kovo', [], linked.reason)
  const seen = { root: labRoot, copied: place.copied, composeFile: shown }
  const restore = { args: base, override: recorded, service, network: network.name, alias, ...seen }
  const forgotten = await forgottenClerkUsers(ctx, input.rpc, {
    repo: repoDir, projectId: registered.projectId, isNew, recorded: readUntoldUsers(input.home, project),
  })
  const record = { projectId: registered.projectId, origin, restore, hostPorts: [], database, untoldUsers: forgotten.untold }
  // Copying the code deletes the server's old copy first, and a restore never copies. So until the copy is complete the record
  // has no origin, which reads as a lab that is not booted: whatever stops the copy, setup boots the lab again.
  writeLabRecord(input.home, project, { ...record, origin: '' })
  const copied = await copyRepo(ctx, engine, kovo.id, repoDir, registered.projectId)
  if (copied.kind === 'failed') return failed('register', 'kovo', [], copied.reason)
  writeLabRecord(input.home, project, record)

  const services = readyServices(await serviceStates(lab))
  const to = { home: input.home, kovoId: kovo.id, projectId: registered.projectId, repo: repoDir }
  const addressed = await addNamedAddresses(ctx, engine, input.rpc, to, lent)
  const { projectId, oldGateway, taken } = registered
  const ofGateway = await gatewayWarnings(ctx, input.rpc, { repo: repoDir, projectId, origin, gateway, oldGateway, taken })
  const lost = await lostStandInData(engine, { project, probes: emulate.probes, after: { kind: 'boot' } })
  const emptied = await firestoreEmptied(engine, { project, override, attempt: 'boot', before })
  const unsaved = firestore.kind === 'on' ? await saveFirestore(engine, project, firestore.projectId, EMULATOR_ADDRESS) : []
  const noCopies = await recordReadyLab(engine, input.home, uncopied, { project, service, origin })
  const warnings = [
    ...withoutOverriddenVendorKeys(prepared.warnings, model), ...signInWarnings(signInFile),
    ...serviceWarnings(signInServices, naming.form), ...addressed, ...ofGateway, ...lost, ...emptied,
    ...unsaved, ...noCopies, ...changedProjectWarnings(ctx, registered, () => listsLabAccounts(repoDir)),
    ...clerkWarnings, ...forgotten.warnings, ...notTaken,
    ...(await oldBetterAuthWarnings(repoDir, git)), ...unusedOwnNames(repoDir, file.names),
  ]
  return {
    kind: 'ready', origin, projectId: registered.projectId, services, externalServices, warnings, blockedHosts: [],
    baseImageRegistries: [], credentialChecks: [],
    vendors: [
      ...clerked.vendors, LAB_MAIL_REPORT, ...signInReports(signInFile), ...supabaseReports(supabase),
      ...serviceReports(
        signInServices, signInRoutes(signInFile), naming.form,
        supabase.kind === 'on' ? 'supabase' : taken === 'server_too_old' ? 'server_too_old' : 'none',
      ),
      ...notCoveredReports(prepared.notCovered),
    ],
    database,
    buildHosts: { kind: 'not_built' },
  }
}

/** Healthy/unhealthy per service from `compose ps`; a one-shot (Kovo's `kovo-trust`, a migration) that exited 0 is done.
 * @returns {LabService[]} */
export function readyServices(states) {
  const done = s => s.state === 'exited' && s.exitCode === 0
  return states.map(s => ({ name: s.service, healthy: (s.state === 'running' && (s.health === '' || s.health === 'healthy')) || done(s) }))
}
