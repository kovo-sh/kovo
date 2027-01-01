// What the parts of `kovo lab boot` share: the types of what a boot is given and what it reports, and its failed results.
import { updateCommand, updateKovo } from './install-behind.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {'validate' | 'build' | 'start' | 'health' | 'register'} LabBootStage
 * @typedef {import('./lab-boot-diagnostics.mjs').LabBootFixBy} LabBootFixBy who can fix a failure: the agent (edit
 *   the lab compose file, or list the blocked build hosts in `.kovo/lab.json`, and retry), Kovo's own stack (editing the
 *   compose file cannot help), the sandbox's memory (a lighter build, else a bigger sandbox), or a plain retry (network)
 * @typedef {{ name: string, healthy: boolean }} LabService
 * @typedef {{ name: string, healthy: boolean, logTail: string[], check?: import('./lab-health-check.mjs').HealthAnswer }} FailedLabService
 *   `check`: what the service's own health check said last; absent when it has none that failed
 * @typedef {import('./lab-compose-policy.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {import('./lab-repo-config.mjs').LabWarning} LabWarning
 * @typedef {import('./lab-egress.mjs').BlockedHost} BlockedHost
 * @typedef {import('./lab-egress.mjs').EgressReport} EgressReport
 * @typedef {import('./lab-build-hosts.mjs').BuildHostsReport} BuildHostsReport
 * @typedef {import('./lab-emulate.mjs').CredentialCheck} CredentialCheck
 * @typedef {{ kind: 'ready', origin: string, projectId: string, services: LabService[], externalServices: ExternalService[],
 *     warnings: (LabWarning | import('./lab-egress.mjs').EgressWarning | import('./lab-idp.mjs').SignInWarning
 *       | import('./lab-sign-in-services.mjs').ServiceWarning
 *       | import('./lab-restore.mjs').RefillWarning | import('./lab-restore.mjs').OtherKovoWarning
 *       | import('./lab-stand-in-data.mjs').DataLostWarning
 *       | import('./lab-firestore.mjs').FirestoreEmptyWarning
 *       | import('./lab-firestore-save.mjs').NotSavedWarning
 *       | import('./lab-copy-gate.mjs').CopiesWarning
 *       | import('./lab-address.mjs').AddressWarning
 *       | import('./lab-gateway-accounts.mjs').GatewayWarning
 *       | import('./lab-clerk.mjs').ClerkWarning
 *       | import('./lab-installed-library.mjs').OldLibraryWarning
 *       | import('./lab-own-names.mjs').OwnNameWarning
 *       | import('./lab-found-again.mjs').NotLookedWarning
 *       | import('./lab-wrong-names.mjs').WrongNameWarning
 *       | import('./lab-register.mjs').ProjectChangedWarning
 *       | import('./lab-clerk-events.mjs').ForgottenUsersWarning
 *       | import('./lab-sign-in-events.mjs').EventsWarning
 *       | import('./nested-labs.mjs').StartWarning
 *       | import('./lab-shutdown-warning.mjs').ShutdownWarning)[], blockedHosts: BlockedHost[],
 *     baseImageRegistries: string[], credentialChecks: CredentialCheck[], vendors: import('./lab-vendors.mjs').VendorReport[],
 *     database: import('./lab-database.mjs').LabDatabase,
 *     buildHosts: BuildHostsReport }
 *   | { kind: 'needs_human', reason: string, candidates: LabEntryCandidate[], buildHosts: BuildHostsReport }
 *   | { kind: 'vendor_choice', reason: string, questions: import('./lab-vendors.mjs').VendorQuestion[] }
 *   | { kind: 'lab_file_missing', path: string, said: string }
 *   | { kind: 'failed', stage: LabBootStage, fixBy: LabBootFixBy, services: FailedLabService[], hint: string,
 *     fixes: import('./lab-network.mjs').KovoFix[], blockedHosts: BlockedHost[],
 *     baseImageRegistries: string[], credentialChecks: CredentialCheck[],
 *     buildHosts: BuildHostsReport, labFileGone?: LabFileGone }
 * } LabBootResult `blockedHosts`: outside hosts the lab's egress gate refused (`lab-egress.mjs`); a block alone never
 *   fails a boot. `fixes`: the commands to run before booting again, empty when only `fixBy` says what to do.
 *   `baseImageRegistries`: the registries the engine pulled the builds' base images from.
 *   `credentialChecks`: every made-up credential Kovo sent the lab's fakes, and whether they refused it.
 *   `buildHosts`: the hosts the image builds are locked to, and those this boot's build learned.
 *   `lab_file_missing`: nobody wrote the lab compose file (`path`) yet, the normal state right after the app is chosen;
 *   `said`: what Kovo did about a lab that still ran, else ''.
 *   `vendor_choice`: a vendor the lab uses needs the user's fake/test/off choice (`lab-vendors.mjs`)
 * @typedef {{ boot: string }} LabFileGone a restore found no lab file where the lab was started from, so every other restore fails too
 *   until it is back. `boot`: the command that says which file to write. Absent: the restore failed for another reason, or an older
 *   Kovo wrote the result
 * @typedef {Extract<LabBootResult, { kind: 'failed' }>} LabBootFailure
 * @typedef {import('./lab-engine.mjs').LabRpc} LabRpc
 * @typedef {import('./lab-network.mjs').EnableLocalLab} EnableLocalLab writes the CLI's local-lab consent overlay
 *   and recreates the Kovo server (`stack.mjs` `enableLocalLab`)
 * @typedef {import('./background-job.mjs').StageProgress | (import('./background-job.mjs').StageProgress
 *   & { amount: import('./terminal-progress.mjs').Amount })} LabProgress one human-readable boot stage
 * @typedef {{
 *   repo: string, labSource: () => Promise<import('./setup-windows.mjs').LabSource>, composeFile: string,
 *   service: string | null, port: number | null,
 *   engine: LabEngine, rpc: LabRpc, home: string, enableLocalLab: EnableLocalLab,
 *   onProgress: (progress: LabProgress) => void, knownProjectId: string | null, learnBuildHosts: boolean, force: boolean,
 *   sameApp: import('./lab-folders.mjs').SameApp | null, fetch: import('./lab-clerk.mjs').ClerkFetch,
 * }} LabBootInput `repo` is the host path; `labSource` copies the repo to where the engine reads it (when it cannot read
 *   the host path) and names that path: called after Kovo's last write to `.kovo/` (`lab-files.mjs`), and again when a file of the
 *   lab changed since (`lab-file-reads.mjs`);
 *   `composeFile` is relative to `repo` and must live under `<repo>/.kovo/`; `onProgress`
 *   receives each stage (the background job publishes it for `kovo lab boot --json`); `knownProjectId` is the
 *   project setup already registered for this repo (reused when the lab record is gone), null when none;
 *   `learnBuildHosts`: `--learn-build-hosts`, learn the build hosts again (a lab with none recorded learns anyway); `force`: `--force`,
 *   start every service of the lab again; `sameApp`: the user's yes to the folder, which the start writes down; `fetch` reaches Clerk
 *   when the lab runs Clerk in test mode with no keys of the user's (`lab-clerk.mjs`), and asks registries how large an image is
 * @typedef {import('./install-behind.mjs').InstallCtx & { cwd: string, env: Record<string, string | undefined>,
 *   now: () => number, sleep: (ms: number) => Promise<void>, runner: (command: string, args: string[], options?: object) => Promise<RunResult> }} LabCtx
 */

/**
 * @typedef {{ reports: EgressReport[], runtime: { lab: import('./lab-egress.mjs').LabCompose, override: string } | null,
 *   registries: string[], credentialChecks: CredentialCheck[], buildHosts: BuildHostsReport,
 *   begun: boolean, wrongNames: () => Promise<string> }} BootSink `begun`: containers of the lab have changed since; `wrongNames`:
 *   what this start's logs say of a secure name between containers (`lab-wrong-names.mjs`), '' for nothing. The rest is what a ready and
 *   a failed boot both report, filled as the boot goes: the build gate's report, the compose binding plus the `compose up`
 *   override (which defines the runtime gate service) once each gate ran, the base images' registries once pulled, the
 *   fakes' credential checks, and the build hosts once the builds ended
 */

/**
 * @typedef {{ lab: import('./lab-repo-config.mjs').LabSecret[], clerk: import('./lab-secret-scrub.mjs').NamedSecret[] }} LabBootSecrets
 *   every value to scrub from the result. `lab`: those in `.kovo/.env`; `clerk`: the Clerk keys of this start, and those the lab may
 *   still run on (`labClerkSecrets`)
 */

/** What Kovo says first when a lab file is gone: write a new one only when there is no copy of the old one. */
export const LAB_FILE_GONE = 'The lab file is gone. Put it back if there is a copy, for example in git.'

/**
 * @param {LabBootStage} stage @param {LabBootFixBy} fixBy @param {FailedLabService[]} services @param {string} hint
 * @param {import('./lab-network.mjs').KovoFix[]} fixes @returns {LabBootFailure}
 */
export function failed(stage, fixBy, services, hint, fixes = []) {
  return {
    kind: 'failed', stage, fixBy, services, hint, fixes, blockedHosts: [], baseImageRegistries: [], credentialChecks: [],
    buildHosts: { kind: 'not_built' },
  }
}

/** The failure of a build of Kovo's own fake-vendor image. @param {LabCtx} ctx @param {string} name @param {FailedLabService[]} services */
export function ownBuildFailed(ctx, name, services) {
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

/**
 * What the lab does not cover, for every message that calls it ready: the line of each stand-in or service that leaves something untested,
 * each with a leading space; '' when nothing is left out. The record of a boot can be without reports (a running app has no lab).
 * @param {import('./lab-vendors.mjs').VendorReport[] | undefined} vendors
 */
export const notCoveredNote = (vendors = []) =>
  vendors.filter(v => v.untested.length > 0).map(v => ` ${v.note}.`).join('')
