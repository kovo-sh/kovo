// `kovo lab boot` (`kovo lab down` lives in `lab-down.mjs`): the host CLI boots the agent-written
// `<repo>/.kovo/lab.compose.yml` on the user's sandbox engine (rootless Docker, the `kovo` WSL distro, Colima) and
// Kovo only tests it. The server's own LabRunner stays refused behind docker-proxy; nothing here loosens that.
//
//   files     everything Kovo writes to `.kovo/` (`lab-files.mjs`), then the copy of the repo the engine reads, if it needs one
//   validate  `docker compose config --format json` (no blank `KOVO_...` variable, `lab-model.mjs`), then the fail-closed
//             policy (`lab-compose-policy.mjs`)
//   build     the engine pulls the Dockerfiles' base images on its normal network (`lab-base-images.mjs`), then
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
//   health    attach the Kovo server to the entry service's network (no alias), give the entry service a lab-unique
//             alias through a compose override on stdin, and probe the origin from inside the Kovo server
//   emulate   send every Emulate service a random credential Kovo never seeded, from inside the Kovo server; any 2xx
//             fails the boot (`lab-emulate.mjs`: an Emulate that accepts bogus credentials fabricates findings)
//   register  create/update the local-lab Kovo project (origin approved as its seed) and copy the code read-only
//             into `/data/repos/<projectId>/local/<repo>` with `docker cp -a -`
//
// Lab compose runs with a minimal process env (what the engine CLI needs) plus the repo's own `.env.example` / `.env`
// and the lab's `.kovo/.env` (secrets, never copied or committed) as `--env-file`s, so `${VAR}` in the lab file can
// never pull a host secret into the app. Before validating, `lab-repo-config.mjs` keeps `.kovo/.env` gitignored and
// refuses a committable `.kovo/` file holding one of its values; every failure is scrubbed of those values.
import {
  existsSync,
  readFileSync,
  rmSync,
  statSync,
} from 'node:fs'
import { basename, join, posix, win32 } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { addNamedAddresses } from './lab-address.mjs'
import { updateCommand, updateKovo } from './install-behind.mjs'
import { chooseLabEntry } from './lab-compose-policy.mjs'
import { validateLabCompose } from './lab-compose-validate.mjs'
import {
  blamingDeadEngine,
  buildkitErrors,
  containerStops,
  diagnoseOutOfMemory,
  diagnoseRegistryFault,
  existingLabVolumes,
  probeFailureHint,
  reusedVolumesNote,
  sandboxHost,
  silentEntryHint,
} from './lab-boot-diagnostics.mjs'
import {
  diagnoseBuildBlocks,
  egressOverride,
  groupBlockedHosts,
  mergeEgressReports,
  runtimeEgressReport,
} from './lab-egress.mjs'
import { closeLabToHost } from './lab-host-wall.mjs'
import { buildHostsNote, buildReach, settleBuildHosts } from './lab-build-hosts.mjs'
import { appFiles } from './lab-app-files.mjs'
import { baseImagesLabel, planBaseImages, stageBaseImages } from './lab-base-images.mjs'
import { labBuildOverride, labImageNames, recordingPulls, withLabImages } from './lab-image-names.mjs'
import { buildDownloads, diagnoseBuilder, startLabBuild, stopLabBuild } from './lab-build.mjs'
import { stageBuildFolders } from './lab-build-folder.mjs'
import { planTransparentMode } from './lab-ca.mjs'
import { clerkSignIn, KOVO_CLERK_KEYS, registerLabSignIn } from './lab-clerk.mjs'
import { planLabSubnets, readHostRoutes } from './lab-dns.mjs'
import { buildLabel, buildSubject, labModelValues, valueMask, withBuildHeartbeat } from './lab-build-progress.mjs'
import { LAB_MAIL_REPORT } from './lab-ext.mjs'
import { linkLabExt, prepareLabExt, withLabExt } from './lab-ext-state.mjs'
import { LAB_BOOT_WAIT_MS, labAlias } from './lab-engine.mjs'
import { probeEmulateCredentials, withSeedHash } from './lab-emulate.mjs'
import { kovoEmulateBuild } from './lab-emulate-layer.mjs'
import { aliasesOverride, entryTargets, settleEntry, withLabNames } from './lab-entry.mjs'
import { clearCopyDue, writeLabFiles } from './lab-files.mjs'
import { readLabModel } from './lab-model.mjs'
import { labMounts, recordLabMounts, startAgain, stopForNewStart, tellingStops } from './lab-mounted-files.mjs'
import {
  boundedLogTail,
  buildFailureLog,
  consentedKovoContainer,
  diagnoseReach,
  joinNetwork,
  lastLine,
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_PROBE_ATTEMPT_TIMEOUT_MS,
  output,
  probeOrigin,
} from './lab-network.mjs'
import { readLabRecord, writeLabRecord } from './lab-record.mjs'
import { registerLabProject } from './lab-register.mjs'
import {
  checkLabSourcesCommittable,
  labCompose,
  LAB_ENV_FILES,
  labModelSources,
  labPullText,
  notCoveredReports,
  scrubLabSecrets,
  withoutOverriddenVendorKeys,
} from './lab-repo-config.mjs'
import { LAB_ENV_FILE, listRepoFiles, repoTar } from './lab-repo-copy.mjs'
import { awaitLabelledOneShots, labelledOneShots } from './lab-oneshot.mjs'
import { onceSeedProblem, settleOnceSeeds } from './lab-seed-once.mjs'
import { mayKeepLab, mayStartLab } from './lab-shared-names.mjs'
import { missingServiceImages, pullServiceImages } from './lab-service-images.mjs'
import { saveLabEntry, wantedLabEntry } from './lab-state.mjs'
import { registerLabVendorRoutes, vendorRoutesRequest } from './lab-vendor-routes.mjs'
import {
  labIssuerHosts, planLabIdp, probeLabIdp, signInReports, signInRoutes, signInWarnings,
} from './lab-idp.mjs'
import {
  pullSupabaseImages, supabaseProbe, supabaseReports, withLabSupabase,
  supabaseGateway, withSupabaseCallback,
} from './lab-supabase.mjs'
import { probeLabSupabase } from './lab-supabase-checks.mjs'
import { lostStandInData, withStandInData } from './lab-stand-in-data.mjs'
import { bringLabUp, diagnoseFailedUp, diagnoseStoppedFake, readServiceStates, serviceStates } from './lab-up-failure.mjs'
import { checkVendorFakes, fakedVendorHosts, fakeVendorRoutes } from './lab-vendors.mjs'
import { toWslPath } from './runtime/windows-engine.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'

export {
  boundedLogTail,
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_PROBE_ATTEMPT_TIMEOUT_MS,
  LAB_PROBE_PAUSE_MS,
} from './lab-network.mjs'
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

/** Server data volume layout read by white-box runs: `<KOVO_DATA_DIR>/repos/<projectId>/<owner>/<repo>`. */
const SERVER_REPOS_DIR = '/data/repos'
const REPO_OWNER_DIR = 'local'
/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {'validate' | 'build' | 'start' | 'health' | 'register'} LabBootStage
 * @typedef {import('./lab-boot-diagnostics.mjs').LabBootFixBy} LabBootFixBy who can fix a failure: the agent (edit
 *   the lab compose file, or list the blocked build hosts in `.kovo/lab.json`, and retry), Kovo's own stack (editing the
 *   compose file cannot help), the sandbox's memory (a lighter build, else a bigger sandbox), or a plain retry (network)
 * @typedef {{ name: string, healthy: boolean }} LabService
 * @typedef {{ name: string, healthy: boolean, logTail: string[] }} FailedLabService
 * @typedef {import('./lab-compose-policy.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {import('./lab-repo-config.mjs').LabWarning} LabWarning
 * @typedef {import('./lab-egress.mjs').BlockedHost} BlockedHost
 * @typedef {import('./lab-egress.mjs').EgressReport} EgressReport
 * @typedef {import('./lab-build-hosts.mjs').BuildHostsReport} BuildHostsReport
 * @typedef {import('./lab-emulate.mjs').CredentialCheck} CredentialCheck
 * @typedef {{ kind: 'ready', origin: string, projectId: string, services: LabService[], externalServices: ExternalService[],
 *     warnings: (LabWarning | import('./lab-egress.mjs').EgressWarning | import('./lab-idp.mjs').SignInWarning
 *       | import('./lab-restore.mjs').RefillWarning | import('./lab-stand-in-data.mjs').DataLostWarning
 *       | import('./lab-address.mjs').AddressWarning)[], blockedHosts: BlockedHost[],
 *     baseImageRegistries: string[], credentialChecks: CredentialCheck[], vendors: import('./lab-vendors.mjs').VendorReport[],
 *     buildHosts: BuildHostsReport }
 *   | { kind: 'needs_human', reason: string, candidates: LabEntryCandidate[], buildHosts: BuildHostsReport }
 *   | { kind: 'vendor_choice', reason: string, questions: import('./lab-vendors.mjs').VendorQuestion[] }
 *   | { kind: 'lab_file_missing', path: string }
 *   | { kind: 'failed', stage: LabBootStage, fixBy: LabBootFixBy, services: FailedLabService[], hint: string,
 *     fixes: import('./lab-network.mjs').KovoFix[], blockedHosts: BlockedHost[], baseImageRegistries: string[], credentialChecks: CredentialCheck[],
 *     buildHosts: BuildHostsReport }
 * } LabBootResult `blockedHosts`: outside hosts the lab's egress gate refused (`lab-egress.mjs`); a block alone never
 *   fails a boot. `fixes`: the commands to run before booting again, empty when only `fixBy` says what to do.
 *   `baseImageRegistries`: the registries the engine pulled the builds' base images from.
 *   `credentialChecks`: every made-up credential Kovo sent the lab's fakes, and whether they refused it.
 *   `buildHosts`: the hosts the image builds are locked to, and those this boot's build learned.
 *   `lab_file_missing`: nobody wrote the lab compose file (`path`) yet, the normal state right after the app is chosen.
 *   `vendor_choice`: a vendor the lab uses needs the user's fake/test/off choice (`lab-vendors.mjs`)
 * @typedef {import('./lab-engine.mjs').LabRpc} LabRpc
 * @typedef {import('./lab-network.mjs').EnableLocalLab} EnableLocalLab writes the CLI's local-lab consent overlay
 *   and recreates the Kovo server (`stack.mjs` `enableLocalLab`)
 * @typedef {{ label: string, step: number, total: number | null }} LabProgress one human-readable boot stage
 * @typedef {{
 *   repo: string, labSource: () => Promise<import('./setup-windows.mjs').LabSource>, composeFile: string,
 *   service: string | null, port: number | null,
 *   engine: LabEngine, rpc: LabRpc, home: string, enableLocalLab: EnableLocalLab,
 *   onProgress: (progress: LabProgress) => void, knownProjectId: string | null, learnBuildHosts: boolean, force: boolean,
 *   fetch: import('./lab-clerk.mjs').ClerkFetch,
 * }} LabBootInput `repo` is the host path; `labSource` copies the repo to where the engine reads it (when it cannot read
 *   the host path) and names that path: called once, after Kovo's last write to `.kovo/` (`lab-files.mjs`);
 *   `composeFile` is relative to `repo` and must live under `<repo>/.kovo/`; `onProgress`
 *   receives each stage (the background job publishes it for `kovo lab boot --json`); `knownProjectId` is the
 *   project setup already registered for this repo (reused when the lab record is gone), null when none;
 *   `learnBuildHosts`: `--learn-build-hosts`, learn the build hosts again (a lab with none recorded learns anyway); `force`: `--force`,
 *   start every service of the lab again; `fetch` reaches Clerk when the lab runs Clerk in test mode with no keys of the user's
 *   (`lab-clerk.mjs`), and asks registries how large an image is
 * @typedef {import('./lab-record.mjs').LabRestoreSpec} LabRestoreSpec
 * @typedef {import('./lab-record.mjs').LabRecord} LabRecord
 * @typedef {import('./install-behind.mjs').InstallCtx & { cwd: string, now: () => number, sleep: (ms: number) => Promise<void>,
 *   runner: (command: string, args: string[], options?: object) => Promise<RunResult> }} LabCtx
 * @typedef {import('./lab-down.mjs').LabDownResult} LabDownResult
 */

/**
 * @param {LabBootStage} stage @param {LabBootFixBy} fixBy @param {FailedLabService[]} services @param {string} hint
 * @param {import('./lab-network.mjs').KovoFix[]} fixes @returns {LabBootResult}
 */
function failed(stage, fixBy, services, hint, fixes = []) {
  return {
    kind: 'failed', stage, fixBy, services, hint, fixes, blockedHosts: [], baseImageRegistries: [], credentialChecks: [],
    buildHosts: { kind: 'not_built' },
  }
}

/** The failure of a build of Kovo's own fake-vendor image. @param {LabCtx} ctx @param {string} name @param {FailedLabService[]} services */
function ownBuildFailed(ctx, name, services) {
  const hint =
    `Building ${name} failed. It is Kovo's own image for the fake vendors, not a mistake in the lab file: change nothing ` +
    'there. The log tail shows the error. The build downloads packages from the npm registry, so first check this ' +
    "computer's network (proxy, VPN, firewall) and run `kovo lab boot --json` again. If it fails the same way, " +
    `${updateKovo(ctx, 'then boot the lab again')}.`
  const update = updateCommand(ctx)
  const fixes = update.kind === 'pinned'
    ? []
    : [{ text: 'Update Kovo, if the network works and the build still fails', command: update.command }]
  return failed('build', 'kovo', services, hint, fixes)
}

/** Join repo-relative segments onto the engine's view of the repo (POSIX unless a Windows drive path). */
export function engineJoin(root, segments) {
  return (/^[A-Za-z]:[\\/]/.test(root) ? win32 : posix).join(root, ...segments)
}

/**
 * Hint for an origin Kovo cannot reach, from resolved vs expected addresses: only a name that resolves to the entry
 * container makes the listener the agent's problem.
 * @param {import('./lab-network.mjs').ReachDiagnosis} reach @param {{ origin: string, service: string,
 *   port: number | string, reason: string, retry: string }} what
 * @returns {{ fixBy: LabBootFixBy, hint: string }}
 */
export function unreachableHint(reach, what) {
  const head = `Kovo cannot reach ${what.origin} from its network (${what.reason}).`
  switch (reach.kind) {
    case 'resolves_to_app':
      return {
        fixBy: 'compose_file',
        hint:
          `${head} ${reach.alias} resolves to ${reach.expected}, the ${what.service} container, so nothing answers on port ` +
          `${what.port}: make ${what.service} listen on 0.0.0.0:${what.port}, or pass --service/--port for the right entry, then retry.`,
      }
    case 'resolves_elsewhere':
      return {
        fixBy: 'kovo',
        hint:
          `${head} ${reach.alias} resolves to ${reach.resolved.join(', ') || 'no address'} inside Kovo, but ${what.service} is at ` +
          `${reach.expected ?? 'no address'} on the lab network. This is a Kovo networking problem, not your lab file: ${what.retry}.`,
      }
    case 'unknown':
      return {
        fixBy: 'compose_file',
        hint:
          `${head} Kovo could not compare addresses (${reach.detail}). Check that ${what.service} is running and listens on ` +
          `0.0.0.0:${what.port}, then retry.`,
      }
    default:
      throw new Error(`unexpected reach diagnosis ${JSON.stringify(reach)}`)
  }
}

/**
 * @typedef {{ reports: EgressReport[], runtime: { lab: import('./lab-egress.mjs').LabCompose, override: string } | null,
 *   registries: string[], credentialChecks: CredentialCheck[], buildHosts: BuildHostsReport }} BootSink what a ready and
 *   a failed boot both report, filled as the boot goes: the build gate's report, the compose binding plus the `compose up`
 *   override (which defines the runtime gate service) once each gate ran, the base images' registries once pulled, the
 *   fakes' credential checks, and the build hosts once the builds ended
 */

/**
 * @typedef {{ lab: import('./lab-repo-config.mjs').LabSecret[], clerk: import('./lab-repo-config.mjs').LabSecret[],
 *   clerkFrom: string }} LabBootSecrets every value to scrub from the result; `clerkFrom`: where the Clerk keys live
 */

/**
 * Validate, boot, connect, probe and register the repo's lab; no `.kovo/.env` value ever leaves in the result.
 * @param {LabCtx} ctx @param {LabBootInput} input @returns {Promise<LabBootResult>}
 */
export async function labBoot(ctx, input) {
  /** @type {LabBootSecrets} */
  const secrets = { lab: [], clerk: [], clerkFrom: KOVO_CLERK_KEYS }
  /** @type {BootSink} */
  const egress = { reports: [], runtime: null, registries: [], credentialChecks: [], buildHosts: { kind: 'not_built' } }
  const { result, stopped } = await blamingDeadEngine(input.engine, engine => bootLab(ctx, { ...input, engine }, secrets, egress))
  const { buildHosts } = egress
  const note = buildHostsNote(buildHosts)
  if (result.kind === 'needs_human') return { ...result, reason: result.reason + note, buildHosts }
  if (result.kind === 'vendor_choice' || result.kind === 'lab_file_missing') return result
  if (egress.runtime !== null && !stopped) egress.reports.push(await runtimeEgressReport(egress.runtime.lab, egress.runtime.override))
  const { attempts, warnings } = mergeEgressReports(egress.reports)
  const { registries, credentialChecks } = egress
  const blockedHosts = groupBlockedHosts(attempts, result.kind)
  const egressed = { blockedHosts, baseImageRegistries: registries, credentialChecks, buildHosts }
  const reported =
    result.kind === 'ready'
      ? { ...result, ...egressed, warnings: [...result.warnings, ...warnings] }
      : { ...result, ...egressed, hint: result.hint + note }
  return scrubLabSecrets(scrubLabSecrets(reported, secrets.lab, LAB_ENV_FILE), secrets.clerk, secrets.clerkFrom)
}

/**
 * @param {LabCtx} ctx @param {LabBootInput} input
 * @param {LabBootSecrets} secrets
 *   filled with the `.kovo/.env` values once read (`lab`) and the Clerk keys compose gets as process env
 * @param {BootSink} egress
 * @returns {Promise<LabBootResult>}
 */
async function bootLab(ctx, input, secrets, egress) {
  const { engine } = input
  const files = await writeLabFiles(ctx, input, secrets)
  if (files.kind === 'refused') return failed('validate', files.fixBy, [], files.hint)
  if (files.kind !== 'written') return files
  // Kovo's last write to `.kovo/` is behind us: only now does the engine get a path to read the repo from. An edit from here on is one
  // that the containers may not have yet.
  const appFilesNow = appFiles(files.repoDir, files.composePath)
  const source = await input.labSource()
  if (source.kind === 'blocked')
    return failed('start', 'kovo', [], redactText(source.reason), normalizeRemediation(source.remediation))
  clearCopyDue(input.home, files.project)
  const labRoot = source.path
  const { repoDir, composePath, shown, project, git, signInFile, supabase, prepared, vendors, clerk, clerked } = files
  const envFiles = LAB_ENV_FILES.map(file => file.split('/')).filter(segments => {
    const file = join(repoDir, ...segments)
    return existsSync(file) && statSync(file).isFile()
  })
  const envArgs = envFiles.flatMap(segments => ['--env-file', engineJoin(labRoot, segments)])
  const base = ['-p', project, '-f', engineJoin(labRoot, shown.split('/')), ...envArgs]
  const bound = { repo: repoDir, project, args: base, env: clerked.env }
  const lab = labCompose(engine, bound)
  /** @param {import('./lab-boot-diagnostics.mjs').BootStops | null} boot null: no container of this boot exists yet */
  const outOfMemory = (what, texts, boot) => diagnoseOutOfMemory(engine, { what, texts, boot, host: sandboxHost(input.home) })

  input.onProgress({ label: 'validating the lab file', step: 1, total: null })
  const normalized = await lab(['config', '--format', 'json'])
  const text = readFileSync(composePath, 'utf8')
  const read = readLabModel(normalized, { text, shown, envFiles: envFiles.map(segments => join(repoDir, ...segments)) })
  if (read.kind === 'refused') return failed('validate', read.fixBy, read.services, read.hint)
  const { model } = read
  const policy = validateLabCompose(model, { root: labRoot, hostRoot: repoDir, project, text, shown })
  if (policy.kind === 'refused') return failed('validate', 'compose_file', policy.services, policy.hint)
  const seedProblem = onceSeedProblem(project, model, supabase)
  if (seedProblem !== null) return failed('validate', 'compose_file', [], seedProblem)
  const { emulate } = policy
  const sidecars = [...new Set(emulate.probes.map(p => p.composeService))]
  const fakes = await checkVendorFakes(repoDir, vendors, emulate.services)
  if (fakes.kind === 'invalid') return failed('validate', 'compose_file', [], fakes.reason)
  if (fakes.kind === 'ask') return { kind: 'vendor_choice', reason: fakes.reason, questions: fakes.questions }
  const sources = await checkLabSourcesCommittable(repoDir, git, labModelSources(model, labRoot), shown)
  if (sources.kind === 'refused') return failed('validate', 'compose_file', [], redactText(sources.hint))
  const entry = chooseLabEntry(model, wantedLabEntry(input.home, project, model, { service: input.service, port: input.port }))
  const chosen = input.service !== null || input.port !== null
  if (entry.kind === 'ambiguous')
    return { kind: 'needs_human', reason: entry.reason, candidates: entry.candidates, buildHosts: { kind: 'not_built' } }
  const reachable = entryTargets(model, entry.kind === 'entry' ? [entry] : entry.candidates, s => labAlias(project, s))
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
  const baseImages = planBaseImages(model, { root: labRoot, hostRoot: repoDir, secrets: [...prepared.secrets, ...secrets.clerk] })
  if (baseImages.kind === 'refused') return failed('validate', 'compose_file', [], baseImages.reason)

  const builds = Object.keys(model.services)
    .sort()
    .filter(name => model.services[name]?.build)
  const pulls = baseImages.refs.length > 0 ? 1 : 0
  const names = labImageNames(model, project)
  const toDownload = await missingServiceImages(engine, model, names)
  const downloads = toDownload.length > 0 ? 1 : 0
  const checks = (emulate.probes.length > 0 ? 1 : 0) + (signInFile.kind === 'on' ? 1 : 0)
  const total = builds.length + pulls + downloads + 5 + checks + (supabase.kind === 'on' ? 2 : 0)
  let step = 1
  const stage = label => {
    const progress = { label, step: ++step, total }
    input.onProgress(progress)
    return progress
  }
  // A faked vendor's hosts route to its sidecar, never out: settle them first, then the hosts the lab may reach.
  const idpRoutes = signInRoutes(signInFile)
  const fakedHosts = [...(await fakedVendorHosts(repoDir, vendors)), ...idpRoutes]
  const faked = new Set(fakedHosts.map(f => f.host))
  const externalServices = clerked.externalServices.filter(s => !faked.has(s.host))
  const labNetworks = Object.keys(model.networks ?? {})
  const plan = await planLabSubnets(engine, { home: input.home, project, networks: labNetworks, hostRoutes: readHostRoutes })
  if (plan.kind === 'failed') return failed(builds.length > 0 ? 'build' : 'start', 'kovo', [], plan.reason)
  const gateDeadline = ctx.now() + LAB_BOOT_WAIT_MS
  const net = plan.subnets.build
  const pulled = await stageBaseImages(engine, { home: input.home, project, plan: baseImages }, missing =>
    stage(baseImagesLabel(baseImages.refs, missing)),
  )
  if (pulled.kind === 'failed') {
    const services = [{ name: 'base images', healthy: false, logTail: pulled.logTail }]
    if (pulled.fixBy === 'this_computer') return failed('build', pulled.fixBy, services, pulled.reason)
    const fault = diagnoseRegistryFault('Pulling the base images', pulled.logTail.join('\n'))
    if (fault.kind === 'network') return failed('build', 'network', services, fault.hint)
    return failed('build', pulled.fixBy, services, pulled.reason)
  }
  egress.registries = baseImages.registries
  const dir = join(pulled.dir, 'dockerfiles')
  const engineDir = source.kind === 'distro' ? toWslPath(dir) : dir
  const folders = await stageBuildFolders(model, { root: labRoot, hostRoot: repoDir, shown, git, dir, engineDir })
  if (folders.kind === 'failed') {
    rmSync(pulled.dir, { recursive: true, force: true })
    return failed('build', folders.fixBy, [], redactText(folders.reason))
  }
  const reach = buildReach(prepared.buildHosts, input.learnBuildHosts)
  const gate = builds.length === 0 ? null : await startLabBuild(ctx, engine, {
    project, externalServices, reach, fakedHosts: [...faked], net,
    deadline: gateDeadline,
  })
  if (gate?.kind === 'failed') {
    rmSync(pulled.dir, { recursive: true, force: true })
    const logs = gate.logTail.length === 0 ? [] : [{ name: 'kovo-builder', healthy: false, logTail: gate.logTail }]
    return failed('build', 'kovo', logs, gate.reason)
  }
  // The base images' layouts as named build contexts (`lab-base-images.mjs`), the Dockerfiles with their ignore files and the
  // lab's own names for what is built (`lab-image-names.mjs`), on stdin like the `up` override.
  const buildInput = Buffer.from(labBuildOverride(pulled.override, model, names, folders.dockerfiles))
  let ended = /** @type {{ report: EgressReport, hosts: BuildHostsReport } | null} */ (null)
  /** Remove the builder and its gate and settle the build hosts, once. @param {boolean} completed every image was built */
  const endBuild = async completed => {
    if (gate === null || ended !== null) return ended
    const report = await stopLabBuild(engine, gate)
    const hosts = settleBuildHosts(repoDir, reach, { allow: gate.gate.allow, reached: report.reached, completed })
    egress.reports.push(report)
    egress.buildHosts = hosts
    return (ended = { report, hosts })
  }
  const given = [...secrets.lab, ...secrets.clerk].map(s => s.value)
  const mask = valueMask([...labModelValues(model), ...given, ...(gate === null ? [] : [gate.gate.proxy])])
  const readDownloads = gate === null ? null : buildDownloads(engine, gate)
  try {
    for (const name of builds) {
      const subject = buildSubject(model, name, labRoot)
      const base = stage(buildLabel(subject))
      const flags = [...(gate?.buildArgs ?? []), name]
      const emulated = sidecars.includes(name)
      const heartbeat = { report: input.onProgress, base, emulate: emulated, now: ctx.now, subject, mask, readDownloads }
      const built = await withBuildHeartbeat(heartbeat, onLine =>
        lab(['-f', '-', 'build', ...flags], { input: buildInput, onLine }),
      )
      if (built.code !== 0) {
        const services = [{ name, healthy: false, logTail: buildFailureLog(output(built)) }]
        const oom = await outOfMemory(`Building ${name}`, [output(built)], null)
        if (oom.kind === 'out_of_memory') return failed('build', oom.fixBy, services, oom.hint)
        const builder = gate === null ? null : await diagnoseBuilder(engine, gate, name, built)
        if (builder?.kind === 'builder_failed')
          return failed('build', 'kovo', [...services, { name: 'kovo-builder', healthy: false, logTail: builder.logTail }], builder.reason)
        // A download the gate blocked is not the lab file's fault: read what it blocked first.
        const end = await endBuild(false)
        const buildHosts = end?.hosts.kind === 'learned' ? end.hosts.hosts : reach.hosts
        const own = kovoEmulateBuild(model.services[name])
        // The gate's report covers every build of this boot: Kovo's own image counts only the hosts its own log names.
        const attempts = (end?.report.attempts ?? []).filter(a => !own || output(built).includes(a.host))
        const blocks = end === null
          ? null
          : diagnoseBuildBlocks({ ...end.report, attempts }, { service: name, log: output(built), faked: fakedHosts, buildHosts })
        if (blocks !== null && blocks.kind !== 'none')
          return failed('build', blocks.kind === 'build_hosts_blocked' ? 'build_hosts' : 'compose_file', services, blocks.hint)
        const fault = diagnoseRegistryFault(`Building ${name}`, buildkitErrors(output(built)))
        if (fault.kind === 'network') return failed('build', 'network', services, fault.hint)
        if (own) return ownBuildFailed(ctx, name, services)
        // A path the build put together itself (`$DIR/build.sh`) is one that Kovo could not see.
        const unseen = folders.dockerfiles[name] !== undefined && output(built).includes('.kovo/')
          ? ' If the log misses a file in .kovo/: an image gets only those whose path (`.kovo/<file>`) the Dockerfile, the lab ' +
            "file or the app's code names, and never Kovo's own (`.env`, `lab.json`, the lab file)."
          : ''
        const hint = `Building ${name} failed. Fix ${shown} (or the Dockerfile it builds) using the log tail, then retry.${unseen}`
        return failed('build', 'compose_file', services, hint)
      }
    }
    await endBuild(true)
  } finally {
    await endBuild(false)
    rmSync(pulled.dir, { recursive: true, force: true })
  }

  if (supabase.kind === 'on') {
    const pulling = stage('checking the Supabase images')
    const ready = await pullSupabaseImages(engine, supabase, label => input.onProgress({ ...pulling, label }))
    if (ready.kind === 'failed')
      return failed('start', ready.fixBy, [{ name: 'supabase images', healthy: false, logTail: ready.logTail }], ready.hint)
  }
  if (toDownload.length > 0) {
    const pulling = stage('downloading the images of the lab')
    const onDownload = label => input.onProgress({ ...pulling, label })
    const how = { home: input.home, model, shown, fetch: input.fetch, told: labPullText(bound), onDownload }
    const ready = await pullServiceImages(engine, toDownload, how)
    if (ready.kind === 'failed')
      return failed('start', ready.fixBy, ready.services.map(name => ({ name, healthy: false, logTail: ready.logTail })), ready.hint)
  }
  const starting = stage('starting the lab')
  // Transparent mode: faked vendor hosts resolve inside the lab to the sidecar faking them, over lab-CA HTTPS.
  const idp = signInFile.kind === 'on' ? planLabIdp(repoDir, withSupabaseCallback(signInFile, supabase), targets.map(t => t.origin)) : null
  const extPlace = await prepareLabExt(engine, project)
  if (extPlace.kind === 'failed') return failed('start', 'kovo', [], extPlace.reason)
  const routes = [...(await fakeVendorRoutes(repoDir, vendors, emulate.probes)), ...idpRoutes]
  const transparent = planTransparentMode(input.home, project, routes, ctx.now())
  const own = { origin: targets[0].origin, inRepo: path => engineJoin(labRoot, path.split('/')) }
  const named = withLabNames(aliasesOverride(targets), model, s => labAlias(project, s))
  const standIns = withStandInData(withSeedHash(withLabImages(named, model, names), repoDir, sidecars), model, sidecars)
  const full = withLabSupabase(standIns, model, supabase, own)
  const aliases = withLabExt(full.aliases, full.model, extPlace.place, idp)
  const override = egressOverride(aliases, full.model, externalServices, plan.subnets.lab, transparent)
  const volumes = await existingLabVolumes(engine, project)
  const boot = { project, before: await containerStops(engine, project) }
  const deadline = ctx.now() + LAB_BOOT_WAIT_MS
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
  const beside = () => mayStartLab(ctx, engine, input.rpc, input.home, { project, projectId: knownId, model })
  const alone = await beside()
  if (alone.kind === 'refused') return failed('start', 'kovo', [], alone.reason, alone.fixes)
  const seeded = await onceSeeds()
  if (seeded.kind !== 'known') return failed('start', seeded.fixBy, [], seeded.reason)
  const mounts = labMounts(full.model, { root: labRoot, repo: repoDir, files: appFilesNow })
  const again = startAgain(input.home, project, full.model, mounts, input.force)
  const sayWaiting = what => input.onProgress({ ...starting, label: `${starting.label}: ${what}` })
  const stopped = await stopForNewStart(lab, override, again, boot.before, sayWaiting)
  if (stopped.kind === 'failed') return failed('start', 'kovo', [], stopped.reason)
  const upLab = tellingStops(lab, project, old => (old === null ? input.onProgress(starting) : sayWaiting(`waiting for ${old} to stop`)))
  if (again.kind !== 'none') input.onProgress(starting)
  const closed = await closeLabToHost(ctx, engine, { project, model, lab: upLab, override, deadline })
  // Never leave a lab running with a way around the gate.
  if (closed.kind === 'open') return failed('start', 'kovo', [], closed.reason + (await stop()))
  const started = closed.kind === 'gate_failed'
    ? { kind: /** @type {const} */ ('failed'), up: closed.up }
    : await recordingPulls(engine, input.home, model, () =>
        bringLabUp(ctx, {
          attempt: 'boot', engine, boot, lab: upLab, override, deadline, model: full.model, recreate: closed.moved.kind === 'moved',
          seeded: seeded.done,
        }))
  // Written down at once, also when the start failed. If Kovo cannot tell now, the containers are still there to ask again.
  await onceSeeds()
  if (started.kind === 'failed') {
    const { up } = started
    const why = await diagnoseFailedUp(ctx, engine, {
      attempt: 'boot', home: input.home, repo: repoDir, shown, model, override, lab, up, boot, secrets, signIn: signInFile, supabase,
    })
    return failed(why.stage, why.fixBy, why.services, why.hint + (why.known ? '' : reusedVolumesNote(volumes)), why.fixes)
  }

  recordLabMounts(input.home, project, mounts)

  stage('connecting Kovo to the lab')
  // Another lab may have started meanwhile.
  const still = await beside()
  if (still.kind === 'refused') return failed('start', 'kovo', [], still.reason + (await stop()), still.fixes)
  const kovo = await consentedKovoContainer(engine, input.enableLocalLab)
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

  stage('waiting for the app to answer')
  const logTail = async service =>
    boundedLogTail(output(await lab(['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), '--no-color', service])))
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
    return failed('health', 'compose_file', failedList, hint)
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
    return failed('health', fixBy, [{ name: service, healthy: false, logTail: tail }], hint + reusedVolumesNote(volumes))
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
      return failed('health', proof.fixBy, [{ name, healthy: false, logTail: await logTail(name) }], proof.hint)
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
    if (proof.kind === 'failed') return failed('health', 'kovo', [], redactText(proof.reason))
  }

  if (supabase.kind === 'on') {
    stage("checking that the lab's Supabase refuses forged credentials")
    const proof = await probeLabSupabase(ctx, engine, { kovoId: kovo.id, project, deadline, ...supabaseProbe(repoDir, supabase) })
    egress.credentialChecks.push(...proof.checks)
    if (proof.kind === 'failed') return failed('health', proof.fixBy, [], redactText(proof.hint))
  }

  stage('registering the lab with Kovo')
  const registered = await registerLabProject(input.rpc, knownId, origin, basename(repoDir), supabaseGateway(repoDir, supabase))
  if (registered.kind === 'failed') return failed('register', 'kovo', [], registered.reason)
  // The lab's Clerk Frontend API is the project's sign-in provider: personas sign in there, Kovo never scans it.
  const signIn = clerkSignIn(clerk)
  if (signIn !== null) {
    const provider = await registerLabSignIn(input.rpc, registered.projectId, signIn)
    if (provider.kind === 'failed') return failed('register', 'kovo', [], redactText(provider.reason))
  }
  // Kovo's browsers reach the faked vendor hosts through this gate, as the app does (`lab-vendor-routes.mjs`).
  const visited = {
    ...vendorRoutesRequest(registered.projectId, transparent, entryGate, labIssuerHosts(signInFile)),
    // The sign-in browser loads scripts, styles and fonts from the outside hosts the lab lists.
    listedHosts: externalServices.map(s => s.host),
  }
  const routed = await registerLabVendorRoutes(input.rpc, visited)
  if (routed.kind === 'failed') return failed('register', 'kovo', [], redactText(routed.reason))
  const linked = await linkLabExt(engine, kovo.id, project, registered.projectId)
  if (linked.kind === 'failed') return failed('register', 'kovo', [], linked.reason)
  const restore = { args: base, override, service, network: network.name, alias, root: labRoot, composeFile: shown }
  const record = { projectId: registered.projectId, origin, restore, hostPorts: [] }
  // Copying the code deletes the server's old copy first, and a restore never copies. So until the copy is complete the record
  // has no origin, which reads as a lab that is not booted: whatever stops the copy, setup boots the lab again.
  writeLabRecord(input.home, project, { ...record, origin: '' })
  const copied = await copyRepo(ctx, engine, kovo.id, repoDir, registered.projectId)
  if (copied.kind === 'failed') return failed('register', 'kovo', [], copied.reason)
  writeLabRecord(input.home, project, record)

  const services = readyServices(await serviceStates(lab))
  const lent = { model, root: labRoot, project, entry: { service, network: network.name, alias, origin } }
  const to = { home: input.home, kovoId: kovo.id, projectId: registered.projectId, repo: repoDir }
  const addressed = await addNamedAddresses(ctx, engine, input.rpc, to, lent)
  const lost = await lostStandInData(engine, { project, probes: emulate.probes, after: { kind: 'boot' } })
  const warnings = [
    ...withoutOverriddenVendorKeys(prepared.warnings, model), ...signInWarnings(signInFile), ...addressed, ...lost,
  ]
  return {
    kind: 'ready', origin, projectId: registered.projectId, services, externalServices, warnings, blockedHosts: [],
    baseImageRegistries: [], credentialChecks: [],
    vendors: [
      ...clerked.vendors, LAB_MAIL_REPORT, ...signInReports(signInFile), ...supabaseReports(supabase),
      ...notCoveredReports(prepared.notCovered),
    ],
    buildHosts: { kind: 'not_built' },
  }
}

/** Healthy/unhealthy per service from `compose ps`; a one-shot (Kovo's `kovo-trust`, a migration) that exited 0 is done.
 * @returns {LabService[]} */
export function readyServices(states) {
  const done = s => s.state === 'exited' && s.exitCode === 0
  return states.map(s => ({ name: s.service, healthy: (s.state === 'running' && (s.health === '' || s.health === 'healthy')) || done(s) }))
}

/**
 * Replace `/data/repos/<projectId>` with a fresh snapshot owned by the server user.
 * @returns {Promise<{ kind: 'copied', files: number } | { kind: 'failed', reason: string }>}
 */
async function copyRepo(ctx, engine, id, repoDir, projectId) {
  const listed = await listRepoFiles(repoDir, args => ctx.runner('git', args, {}))
  if (listed.kind === 'failed') return { kind: 'failed', reason: redactText(listed.reason) }
  const uid = await engine.docker(['exec', id, 'id', '-u'])
  const gid = await engine.docker(['exec', id, 'id', '-g'])
  if (
    uid.code !== 0 ||
    gid.code !== 0 ||
    !/^\d+$/.test(uid.stdout.trim()) ||
    !/^\d+$/.test(gid.stdout.trim())
  ) {
    return { kind: 'failed', reason: 'Kovo could not read its server user id to copy the code.' }
  }
  const dest = `${SERVER_REPOS_DIR}/${projectId}`
  for (const args of [
    ['rm', '-rf', dest],
    ['mkdir', '-p', `${dest}/${REPO_OWNER_DIR}`],
  ]) {
    const res = await engine.docker(['exec', id, ...args])
    if (res.code !== 0)
      return { kind: 'failed', reason: `Kovo could not prepare ${dest}: ${lastLine(res)}` }
  }
  const prefix =
    basename(repoDir)
      .replace(/[^A-Za-z0-9_.-]/g, '_')
      .replace(/^\.+/, '_')
      .slice(0, 128) || 'app'
  const tar = repoTar(repoDir, listed.files, {
    prefix,
    uid: Number(uid.stdout.trim()),
    gid: Number(gid.stdout.trim()),
  })
  const res = await engine.docker(['cp', '-a', '-', `${id}:${dest}/${REPO_OWNER_DIR}`], {
    input: tar,
  })
  if (res.code !== 0)
    return { kind: 'failed', reason: `Copying the code into Kovo failed: ${lastLine(res)}` }
  return { kind: 'copied', files: listed.files.length }
}
