// `kovo lab boot` / `kovo lab down`: the host CLI boots the agent-written `<repo>/.kovo/lab.compose.yml` on the user's
// sandbox engine (rootless Docker, the `kovo` WSL distro, Colima) and Kovo only tests it. The server's own LabRunner
// stays refused behind docker-proxy; nothing here loosens that.
//
//   validate  `docker compose config --format json`, then the fail-closed policy (`lab-compose-policy.mjs`)
//   build     the engine pulls the Dockerfiles' base images on its normal network (`lab-base-images.mjs`), then
//             `docker compose build <service>` per built service (failures carry that service's build log), with
//             Kovo's buildx builder on a sealed build network (`lab-build.mjs`: package registries and listed hosts
//             only; the first build learns its hosts, `lab-build-hosts.mjs`) reading those images as named build contexts
//   start     `docker compose up -d --wait` in the lab's own project networks, made internal on fixed subnets
//             (`lab-dns.mjs`): Kovo's egress gate is the only way out and the lab's name server, to hosts listed in
//             `.kovo/lab.json`; the result reports every blocked host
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
import { createHash } from 'node:crypto'
import {
  existsSync,
  readFileSync,
  rmSync,
  statSync,
} from 'node:fs'
import { basename, isAbsolute, join, posix, relative, resolve, sep, win32 } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { redactText } from './fix-prompt.mjs'
import { chooseLabEntry } from './lab-compose-policy.mjs'
import { validateLabCompose } from './lab-compose-validate.mjs'
import {
  buildkitErrors,
  diagnoseOutOfMemory,
  diagnoseRegistryFault,
  existingLabVolumes,
  probeFailureHint,
  reusedVolumesNote,
  sandboxHost,
  silentEntryHint,
} from './lab-boot-diagnostics.mjs'
import {
  checkLabNetworksSealed,
  diagnoseBuildBlocks,
  egressOverride,
  groupBlockedHosts,
  mergeEgressReports,
  runtimeEgressReport,
} from './lab-egress.mjs'
import { buildHostsNote, buildReach, settleBuildHosts } from './lab-build-hosts.mjs'
import { planBaseImages, stageBaseImages } from './lab-base-images.mjs'
import { buildCacheProjects, diagnoseBuilder, removeLabBuilder, startLabBuild, stopLabBuild } from './lab-build.mjs'
import { planTransparentMode, removeLabCa } from './lab-ca.mjs'
import { clerkSignIn, KOVO_CLERK_KEYS, labClerkWiring, prepareLabClerk, registerLabSignIn } from './lab-clerk.mjs'
import { labVolumes, mountedVolumes } from './lab-down-volumes.mjs'
import { planLabSubnets, readHostRoutes } from './lab-dns.mjs'
import { buildLabel, buildSubject, labModelValues, valueMask, withBuildHeartbeat } from './lab-build-progress.mjs'
import { LAB_EXT_SERVICE, LAB_MAIL_REPORT } from './lab-ext.mjs'
import { linkLabExt, prepareLabExt, removeLabExt, withLabExt } from './lab-ext-state.mjs'
import { probeEmulateCredentials, withSeedHash } from './lab-emulate.mjs'
import { aliasesOverride, entryTargets, settleEntry } from './lab-entry.mjs'
import {
  boundedLogTail,
  buildFailureLog,
  consentedKovoContainer,
  containerNetworks,
  diagnoseReach,
  joinNetwork,
  kovoContainer,
  lastLine,
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_PROBE_ATTEMPT_TIMEOUT_MS,
  output,
  probeOrigin,
  PROJECT_LABEL,
} from './lab-network.mjs'
import { isProjectId, registerLabProject } from './lab-register.mjs'
import {
  checkLabSourcesCommittable,
  labModelSources,
  prepareLabRepo,
  scrubLabSecrets,
  withoutOverriddenVendorKeys,
} from './lab-repo-config.mjs'
import { LAB_ENV_FILE, listRepoFiles, repoTar } from './lab-repo-copy.mjs'
import {
  awaitLabelledOneShots,
  completedOneShot,
  labelledOneShots,
  oneShotOutcome,
  oneShotServices,
} from './lab-oneshot.mjs'
import { saveLabEntry, wantedLabEntry } from './lab-state.mjs'
import { registerLabVendorRoutes, vendorRoutesRequest } from './lab-vendor-routes.mjs'
import {
  labIssuerHosts, mintSignInClients, planLabIdp, probeLabIdp, readLabSignIn, signInReports, signInRoutes, signInWarnings,
} from './lab-idp.mjs'
import {
  diagnoseSupabaseStart, mintLabSupabase, pullSupabaseImages, supabaseProbe, supabaseReports, SUPABASE_NAME, withLabSupabase,
  supabaseGateway, withSupabaseCallback,
} from './lab-supabase.mjs'
import { skippedMigrations } from './lab-supabase-migrations.mjs'
import { readLabSupabase } from './lab-supabase-config.mjs'
import { probeLabSupabase } from './lab-supabase-checks.mjs'
import { checkVendorFakes, fakedVendorHosts, fakeVendorRoutes, settleLabVendors } from './lab-vendors.mjs'
import { RpcError, rpcCall } from './rpc.mjs'
import { parseComposePs, resolveStackConfig, runCompose, runStackDocker } from './stack.mjs'

export {
  boundedLogTail,
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_PROBE_ATTEMPT_TIMEOUT_MS,
  LAB_PROBE_PAUSE_MS,
} from './lab-network.mjs'
/** Default agent-written compose file, relative to the repo. */
export const LAB_COMPOSE_FILE = join('.kovo', 'lab.compose.yml')
/**
 * Mirror of a registered server budget (`src/server/run-safety-budgets.ts`), pinned equal by
 * `tests/cli-lab-boot.test.ts`: LAB_BOOT_WAIT_MS = LAB_COLD_BOOT_DISCOVERY_MAX_MS (one wall clock for start + HTTP
 * health). The log tail and probe mirrors live in `lab-network.mjs`.
 */
export const LAB_BOOT_WAIT_MS = 300_000
/** Compose project name prefix of every CLI-booted lab (`kovo lab down` and `kovo uninstall` only touch these). */
export const LAB_PROJECT_PREFIX = 'kovo-lab-'
/** Label marking a lab project's port relay containers on the Kovo VM (`lab-vm.mjs`); `labDown` removes them too. */
export const RELAY_LABEL = 'sh.kovo.lab-relay'
/** Server data volume layout read by white-box runs: `<KOVO_DATA_DIR>/repos/<projectId>/<owner>/<repo>`. */
const SERVER_REPOS_DIR = '/data/repos'
const REPO_OWNER_DIR = 'local'
/** Repo env files lab-file variables come from (repo-relative segments), lowest precedence first. */
const LAB_ENV_FILES = [['.env.example'], ['.env'], ['.kovo', '.env']]
/** Host variables the engine CLI and the runtime adapter need (matched case-insensitively for Windows). */
const LAB_HOST_ENV = new Set([
  'PATH',
  'HOME',
  'DOCKER_HOST',
  'DOCKER_CONTEXT',
  'DOCKER_CONFIG',
  'DOCKER_CERT_PATH',
  'DOCKER_TLS_VERIFY',
  'XDG_RUNTIME_DIR',
  'SYSTEMROOT',
  'WINDIR',
  'USERPROFILE',
  'LOCALAPPDATA',
  'APPDATA',
  'TEMP',
  'TMP',
  'PATHEXT',
  'COMSPEC',
])
const HOSTNAME_MAX = 63
/**
 * `compose up` arguments shared by boot and restore: detached, waiting for health on the boot wall clock, and never
 * building. Every image a lab builds goes through boot's sealed build gate (`startLabBuild`, base-image plan) first; an
 * unbuilt `build:` service (e.g. added to the lab file after a boot) fails `up` instead of building on the default builder.
 */
export const LAB_UP_ARGS = Object.freeze(['up', '-d', '--no-build', '--wait', '--wait-timeout', String(LAB_BOOT_WAIT_MS / 1000)])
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
 *     warnings: (LabWarning | import('./lab-egress.mjs').EgressWarning | import('./lab-idp.mjs').SignInWarning)[], blockedHosts: BlockedHost[],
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
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {import('./lab-network.mjs').EnableLocalLab} EnableLocalLab writes the CLI's local-lab consent overlay
 *   and recreates the Kovo server (`stack.mjs` `enableLocalLab`)
 * @typedef {{ label: string, step: number, total: number | null }} LabProgress one human-readable boot stage
 * @typedef {{
 *   repo: string, labRoot: string, composeFile: string, service: string | null, port: number | null,
 *   engine: LabEngine, rpc: LabRpc, home: string, enableLocalLab: EnableLocalLab,
 *   onProgress: (progress: LabProgress) => void, knownProjectId: string | null, learnBuildHosts: boolean,
 *   fetch: import('./lab-clerk.mjs').ClerkFetch,
 * }} LabBootInput `repo` is the host path; `labRoot` is the same repo as the engine sees it (the distro copy on
 *   the `kovo` WSL distro); `composeFile` is relative to `repo` and must live under `<repo>/.kovo/`; `onProgress`
 *   receives each stage (the background job publishes it for `kovo lab boot --json`); `knownProjectId` is the
 *   project setup already registered for this repo (reused when the lab record is gone), null when none;
 *   `learnBuildHosts`: `--learn-build-hosts`, learn the build hosts again (a lab with none recorded learns anyway); `fetch`
 *   reaches Clerk when the lab runs Clerk in test mode with no keys of the user's (`lab-clerk.mjs`)
 * @typedef {{ args: string[], override: string, service: string, network: string, alias: string, root: string,
 *   composeFile: string }} LabRestoreSpec how to bring the booted lab back with `compose up -d` (engine-view compose
 *   args + the alias override); `root`: the repo as the engine sees it and `composeFile`: the lab file's repo-relative
 *   POSIX path, so a restore re-runs the boot policy on the current lab file (records without them restore nothing)
 * @typedef {{ projectId: string, origin: string, restore: LabRestoreSpec | null, hostPorts: number[] }} LabRecord
 *   `hostPorts`: the lab ports forwarded from host 127.0.0.1 on the Kovo VM (`recordLabHostPorts`); a fresh boot
 *   clears them until its ports are published again
 * @typedef {{ cwd: string, now: () => number, sleep: (ms: number) => Promise<void>,
 *   runner: (command: string, args: string[], options?: object) => Promise<RunResult> }} LabCtx
 * @typedef {{ kind: 'down', project: string, removed: string[] } | { kind: 'failed', project: string, reason: string }} LabDownResult
 */

/** Attempts of one lab RPC while the server does not answer (1 s, 2 s, ... apart: about 45 s in all). */
const LAB_RPC_ATTEMPTS = 10
/** Transport errors of a server that is restarting (a Kovo VM port forward accepts, then resets). */
const RESTARTING = new Set(['ECONNRESET', 'ECONNREFUSED'])

/**
 * Bind {@link rpcCall} to the local Kovo server for a lab boot. Enabling local labs restarts the server, so a call
 * that hits the restart (connection reset or refused) is retried. A session gate 401 means `session.json` belongs to
 * another server (e.g. after switching engines): `remint` replaces it from the running server and the call is
 * retried once. Every other failure throws as is.
 * @param {{ sleep: (ms: number) => Promise<void> }} ctx CLI context (`createContext`)
 * @param {{ connect: () => object, remint: () => Promise<void> }} port `connect`: the current connection (read again
 *   after a re-mint)
 * @returns {LabRpc}
 */
export function connectedLabRpc(ctx, { connect, remint }) {
  return async (name, data) => {
    let reminted = false
    for (let attempt = 1; ; attempt++) {
      try {
        return await rpcCall(ctx, connect(), name, data)
      } catch (error) {
        if (!(error instanceof RpcError)) throw error
        const { failure } = error
        if (failure.kind === 'gate' && failure.status === 401 && !reminted) {
          reminted = true
          await remint()
        } else if (failure.kind === 'unreachable' && RESTARTING.has(failure.code) && attempt < LAB_RPC_ATTEMPTS) {
          await ctx.sleep(attempt * 1_000)
        } else throw error
      }
    }
  }
}

/**
 * The user's sandbox engine as the Kovo stack drives it (same runtime adapter, socket and WSL env forwarding).
 * @param {object} ctx CLI context (may carry `stackRuntime`) @param {string} home Kovo home
 * @returns {LabEngine}
 */
export function labEngine(ctx, home) {
  const config = resolveStackConfig(ctx, home)
  return {
    kovoProject: config.project,
    docker: (args, options = {}) => runStackDocker(ctx, config, args, options),
    compose: (args, options = {}) => runCompose(ctx, config, args, { ...options, env: labComposeEnv(ctx.env, options.env ?? {}) }),
  }
}

/**
 * Lab compose's process env: {@link labHostEnv} plus the variables Kovo itself gives the lab file (the lab's Clerk
 * keys, `lab-clerk.mjs`), which `WSLENV` forwards into the `kovo` WSL distro.
 * @param {Record<string, string | undefined>} env @param {Record<string, string>} given @returns {Record<string, string>}
 */
function labComposeEnv(env, given) {
  const names = Object.keys(given)
  return { ...labHostEnv(env), ...given, ...(names.length === 0 ? {} : { WSLENV: names.join(':') }) }
}

/**
 * The only host variables lab compose sees: the engine CLI's own needs. Lab-file variables come from the repo's
 * env files (`--env-file`), never from the user's shell.
 * @param {Record<string, string | undefined>} env @returns {Record<string, string>}
 */
export function labHostEnv(env) {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [name, value] of Object.entries(env))
    if (value !== undefined && LAB_HOST_ENV.has(name.toUpperCase())) out[name] = value
  return out
}

/**
 * Hostname the Kovo server uses for a lab service: `<lab-slug>-<service>`, unique per lab so two labs with a `web`
 * service never collide on the Kovo container, and a valid DNS label (hashed when it would exceed 63 chars).
 * @param {string} project lab compose project (`labProjectName`) @param {string} service
 */
export function labAlias(project, service) {
  const svc =
    service
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'svc'
  const full = `${project.slice(LAB_PROJECT_PREFIX.length)}-${svc}`
  if (full.length <= HOSTNAME_MAX) return full
  const tag = createHash('sha256').update(`${project}\0${service}`).digest('hex').slice(0, 8)
  return `${full.slice(0, HOSTNAME_MAX - tag.length - 1).replace(/-+$/, '')}-${tag}`
}

/**
 * Compose project of the lab for a host repo path: stable per repo, lowercase, `kovo-lab-<name>-<hash>`.
 * @param {string} repo absolute host path
 */
export function labProjectName(repo) {
  const name =
    basename(repo)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 40) || 'app'
  return `${LAB_PROJECT_PREFIX}${name}-${createHash('sha256').update(repo).digest('hex').slice(0, 8)}`
}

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

/** Join repo-relative segments onto the engine's view of the repo (POSIX unless a Windows drive path). */
function engineJoin(root, segments) {
  return (/^[A-Za-z]:[\\/]/.test(root) ? win32 : posix).join(root, ...segments)
}

const labsDir = home => join(home, 'labs')
const recordPath = (home, project) => join(labsDir(home), `${project}.json`)

const isStringArray = v => Array.isArray(v) && v.every(x => typeof x === 'string')

/** @returns {LabRestoreSpec | null} */
function parseRestore(raw) {
  if (!raw || typeof raw !== 'object') return null
  const { args, override, service, network, alias, root, composeFile } = raw
  const strings = [override, service, network, alias, root, composeFile].every(v => typeof v === 'string' && v !== '')
  return strings && isStringArray(args) ? { args, override, service, network, alias, root, composeFile } : null
}

/**
 * The lab a previous boot registered (`<kovoHome>/labs/<project>.json`); `restore` is null for records written
 * before Kovo recorded how to restart the lab.
 * @param {string} home @param {string} project @returns {LabRecord | null}
 */
export function readLabRecord(home, project) {
  const file = recordPath(home, project)
  if (!existsSync(file)) return null
  const parsed = JSON.parse(readFileSync(file, 'utf8'))
  if (!isProjectId(parsed?.projectId)) return null
  // An older record may spell a default port (`http://app:80`), which no browser origin does.
  const origin = typeof parsed.origin === 'string' && URL.canParse(parsed.origin) ? new URL(parsed.origin).origin : ''
  const ports = Array.isArray(parsed.hostPorts) ? parsed.hostPorts : []
  const hostPorts = ports.filter(p => Number.isInteger(p) && p > 0 && p < 65536)
  return { projectId: parsed.projectId, origin, restore: parseRestore(parsed.restore), hostPorts }
}

/**
 * Record the lab ports now forwarded from host 127.0.0.1, so a later liveness check reads a missing forward (e.g.
 * after a reboot restarted the Kovo VM) as a down lab. No-op when the lab has no record.
 * @param {string} home @param {string} project @param {number[]} hostPorts
 */
export function recordLabHostPorts(home, project, hostPorts) {
  const record = readLabRecord(home, project)
  if (record !== null) writeLabRecord(home, project, { ...record, hostPorts })
}

/** @param {string} home @param {string} project @param {LabRecord} record */
function writeLabRecord(home, project, record) {
  writeFileDurable(recordPath(home, project), `${JSON.stringify(record, null, 2)}\n`, 0o600)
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
  const result = await bootLab(ctx, input, secrets, egress)
  const { buildHosts } = egress
  const note = buildHostsNote(buildHosts)
  if (result.kind === 'needs_human') return { ...result, reason: result.reason + note, buildHosts }
  if (result.kind === 'vendor_choice' || result.kind === 'lab_file_missing') return result
  if (egress.runtime !== null) egress.reports.push(await runtimeEgressReport(egress.runtime.lab, egress.runtime.override))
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
  const repoDir = resolve(ctx.cwd, input.repo)
  const composePath = isAbsolute(input.composeFile)
    ? input.composeFile
    : resolve(repoDir, input.composeFile)
  const rel = relative(repoDir, composePath)
  if (!rel.startsWith(`.kovo${sep}`) || rel.split(sep).includes('..')) {
    return failed(
      'validate',
      'compose_file',
      [],
      `${composePath} is outside ${join(repoDir, '.kovo')}. Write the lab compose file to ${join(repoDir, LAB_COMPOSE_FILE)}.`,
    )
  }
  if (!existsSync(composePath)) return { kind: 'lab_file_missing', path: composePath }
  if (!statSync(composePath).isFile()) {
    return failed(
      'validate',
      'compose_file',
      [],
      `${composePath} is not a file. Write the lab compose file there, then retry.`,
    )
  }
  const git = args => ctx.runner('git', args, {})
  // Before the lab file and `.kovo/.env` are read: the app's sign-in client id and secret must be in there.
  const signInFile = readLabSignIn(repoDir)
  if (signInFile.kind === 'invalid') return failed('validate', 'compose_file', [], signInFile.reason)
  mintSignInClients(repoDir, signInFile)
  const project = labProjectName(repoDir)
  const supabase = readLabSupabase(repoDir, signInFile, labAlias(project, SUPABASE_NAME))
  if (supabase.kind === 'invalid') return failed('validate', 'compose_file', [], supabase.reason)
  mintLabSupabase(repoDir, supabase, ctx.now())
  const prepared = await prepareLabRepo(repoDir, git)
  if (prepared.kind === 'refused') return failed('validate', 'compose_file', [], redactText(prepared.hint))
  secrets.lab.push(...prepared.secrets)
  const vendors = await settleLabVendors(repoDir)
  if (vendors.kind === 'invalid') return failed('validate', 'compose_file', [], vendors.reason)
  if (vendors.kind === 'ask') return { kind: 'vendor_choice', reason: vendors.reason, questions: vendors.questions }
  const shown = rel.split(sep).join('/')
  const clerk = await prepareLabClerk({ fetch: input.fetch, now: ctx.now, git }, { home: input.home, project, repo: repoDir, vendors: vendors.vendors })
  if (clerk.kind === 'failed') return failed('validate', 'kovo', [], clerk.reason)
  const clerked = labClerkWiring(clerk, vendors.vendors, prepared.externalServices)
  secrets.clerk.push(...clerked.secrets)
  secrets.clerkFrom = clerked.from
  const envFiles = LAB_ENV_FILES.filter(segments => {
    const file = join(repoDir, ...segments)
    return existsSync(file) && statSync(file).isFile()
  }).flatMap(segments => ['--env-file', engineJoin(input.labRoot, segments)])
  const base = ['-p', project, '-f', engineJoin(input.labRoot, rel.split(sep)), ...envFiles]
  const lab = (args, options) => engine.compose([...base, ...args], { ...options, env: clerked.env })
  const outOfMemory = (what, texts, inspect) =>
    diagnoseOutOfMemory(engine, { what, texts, project: inspect ? project : null, host: sandboxHost(input.home) })

  input.onProgress({ label: 'validating the lab file', step: 1, total: null })
  const normalized = await lab(['config', '--format', 'json'])
  if (normalized.code !== 0) {
    return failed(
      'validate',
      'compose_file',
      [{ name: 'compose', healthy: false, logTail: boundedLogTail(output(normalized)) }],
      `docker compose rejected ${shown}: ${lastLine(normalized)}. Fix the file, then retry.`,
    )
  }
  let model
  try {
    model = JSON.parse(normalized.stdout)
  } catch (error) {
    return failed(
      'validate',
      'kovo',
      [],
      `Kovo could not read the normalized compose model: ${redactText(String(error), { max: 200 })}`,
    )
  }
  const text = readFileSync(composePath, 'utf8')
  const policy = validateLabCompose(model, { root: input.labRoot, hostRoot: repoDir, project, text, shown })
  if (policy.kind === 'refused') return failed('validate', 'compose_file', policy.services, policy.hint)
  const { emulate } = policy
  const sidecars = [...new Set(emulate.probes.map(p => p.composeService))]
  const fakes = await checkVendorFakes(repoDir, vendors.vendors, emulate.services)
  if (fakes.kind === 'invalid') return failed('validate', 'compose_file', [], fakes.reason)
  if (fakes.kind === 'ask') return { kind: 'vendor_choice', reason: fakes.reason, questions: fakes.questions }
  const sources = await checkLabSourcesCommittable(repoDir, git, labModelSources(model, input.labRoot), shown)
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
  const baseImages = planBaseImages(model, { root: input.labRoot, hostRoot: repoDir, secrets: [...secrets.lab, ...secrets.clerk] })
  if (baseImages.kind === 'refused') return failed('validate', 'compose_file', [], baseImages.reason)

  const builds = Object.keys(model.services)
    .sort()
    .filter(name => model.services[name]?.build)
  const pulls = baseImages.refs.length > 0 ? 1 : 0
  const checks = (emulate.probes.length > 0 ? 1 : 0) + (signInFile.kind === 'on' ? 1 : 0)
  const total = builds.length + pulls + 5 + checks + (supabase.kind === 'on' ? 2 : 0)
  let step = 1
  const stage = label => {
    const progress = { label, step: ++step, total }
    input.onProgress(progress)
    return progress
  }
  // A faked vendor's hosts route to its sidecar, never out: settle them first, then the hosts the lab may reach.
  const idpRoutes = signInRoutes(signInFile)
  const fakedHosts = [...(await fakedVendorHosts(repoDir, vendors.vendors)), ...idpRoutes]
  const faked = new Set(fakedHosts.map(f => f.host))
  const externalServices = clerked.externalServices.filter(s => !faked.has(s.host))
  const labNetworks = Object.keys(model.networks ?? {})
  const plan = await planLabSubnets(engine, { home: input.home, project, networks: labNetworks, hostRoutes: readHostRoutes })
  if (plan.kind === 'failed') return failed(builds.length > 0 ? 'build' : 'start', 'kovo', [], plan.reason)
  const gateDeadline = ctx.now() + LAB_BOOT_WAIT_MS
  const net = plan.subnets.build
  if (pulls > 0) stage(`pulling ${baseImages.refs.length} base image(s) from ${baseImages.registries.join(', ')}`)
  const pulled = await stageBaseImages(engine, { home: input.home, project, plan: baseImages })
  if (pulled.kind === 'failed') {
    const services = [{ name: 'base images', healthy: false, logTail: pulled.logTail }]
    const fault = diagnoseRegistryFault('Pulling the base images', pulled.logTail.join('\n'))
    if (fault.kind === 'network') return failed('build', 'network', services, fault.hint)
    return failed('build', 'compose_file', services, pulled.reason)
  }
  egress.registries = baseImages.registries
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
  // The base images' layouts as named build contexts (`lab-base-images.mjs`), on stdin like the `up` override.
  const contexts = pulled.override === null ? null : Buffer.from(pulled.override)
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
  try {
    for (const name of builds) {
      const subject = buildSubject(model, name, input.labRoot)
      const base = stage(buildLabel(subject))
      const flags = [...(gate?.buildArgs ?? []), name]
      const heartbeat = { report: input.onProgress, base, emulate: sidecars.includes(name), now: ctx.now, subject, mask }
      const built = await withBuildHeartbeat(heartbeat, onLine =>
        contexts === null ? lab(['build', ...flags], { onLine }) : lab(['-f', '-', 'build', ...flags], { input: contexts, onLine }),
      )
      if (built.code !== 0) {
        const services = [{ name, healthy: false, logTail: buildFailureLog(output(built)) }]
        const oom = await outOfMemory(`Building ${name}`, [output(built)], false)
        if (oom.kind === 'out_of_memory') return failed('build', oom.fixBy, services, oom.hint)
        const builder = gate === null ? null : await diagnoseBuilder(engine, gate, name, built)
        if (builder?.kind === 'builder_failed')
          return failed('build', 'kovo', [...services, { name: 'kovo-builder', healthy: false, logTail: builder.logTail }], builder.reason)
        // A download the gate blocked is not the lab file's fault: read what it blocked first.
        const end = await endBuild(false)
        const buildHosts = end?.hosts.kind === 'learned' ? end.hosts.hosts : reach.hosts
        const blocks = end === null
          ? null
          : diagnoseBuildBlocks(end.report, { service: name, log: output(built), faked: fakedHosts, buildHosts })
        if (blocks !== null && blocks.kind !== 'none')
          return failed('build', blocks.kind === 'build_hosts_blocked' ? 'build_hosts' : 'compose_file', services, blocks.hint)
        const fault = diagnoseRegistryFault(`Building ${name}`, buildkitErrors(output(built)))
        if (fault.kind === 'network') return failed('build', 'network', services, fault.hint)
        const hint = `Building ${name} failed. Fix ${shown} (or the Dockerfile it builds) using the log tail, then retry.`
        return failed('build', 'compose_file', services, hint)
      }
    }
    await endBuild(true)
  } finally {
    await endBuild(false)
    rmSync(pulled.dir, { recursive: true, force: true })
  }

  if (supabase.kind === 'on') {
    stage('pulling the Supabase images')
    const ready = await pullSupabaseImages(engine, supabase)
    if (ready.kind === 'failed')
      return failed('start', ready.fixBy, [{ name: 'supabase images', healthy: false, logTail: ready.logTail }], ready.hint)
  }
  stage('starting the lab')
  // Transparent mode: faked vendor hosts resolve inside the lab to the sidecar faking them, over lab-CA HTTPS.
  const idp = signInFile.kind === 'on' ? planLabIdp(repoDir, withSupabaseCallback(signInFile, supabase), targets.map(t => t.origin)) : null
  const ext = await prepareLabExt(engine, project)
  if (ext.kind === 'failed') return failed('start', 'kovo', [], ext.reason)
  const routes = [...(await fakeVendorRoutes(repoDir, vendors.vendors, emulate.probes)), ...idpRoutes]
  const transparent = planTransparentMode(input.home, project, routes, ctx.now())
  const mount = supabase.kind === 'on' && supabase.folder.kind === 'folder' ? engineJoin(input.labRoot, supabase.folder.dir.split('/')) : ''
  const own = { origin: targets[0].origin, mount }
  const full = withLabSupabase(withSeedHash(aliasesOverride(targets), repoDir, sidecars), model, supabase, own)
  const aliases = withLabExt(full.aliases, full.model, ext.place, idp)
  const override = egressOverride(aliases, full.model, externalServices, plan.subnets.lab, transparent)
  const volumes = await existingLabVolumes(engine, project)
  const deadline = ctx.now() + LAB_BOOT_WAIT_MS
  egress.runtime = { lab, override }
  const oneShots = oneShotServices(full.model)
  const labelled = labelledOneShots(model)
  let up = await lab(['-f', '-', ...LAB_UP_ARGS, '--remove-orphans'], { input: Buffer.from(override) })
  // A seed that exited 0 can fail `--wait`: then wait for the long-running services alone (`--no-deps` reruns no seed).
  const seeded = up.code === 0 ? null : oneShotOutcome(await serviceStates(lab), oneShots, labelled)
  if (seeded?.kind === 'seeded') {
    const left = String(Math.max(1, Math.ceil((deadline - ctx.now()) / 1000)))
    up = await lab(['-f', '-', 'up', '-d', '--no-build', '--wait', '--wait-timeout', left, '--no-deps', ...seeded.waitFor], {
      input: Buffer.from(override),
    })
  }
  if (up.code !== 0) {
    const states = await serviceStates(lab)
    const services = await failedServices(lab, model, states, up, oneShots)
    /** The log of a service only Kovo's override defines. */
    const ownLogTail = async name => {
      const logs = ['-f', '-', 'logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), '--no-color', name]
      return boundedLogTail(output(await lab(logs, { input: Buffer.from(override) })))
    }
    if (states.some(s => s.service === LAB_EXT_SERVICE && !(s.state === 'running' && s.health === 'healthy'))) {
      const hint = "Kovo's mail catcher and sign-in provider did not start. If its log tail names a value of `signIn` in " +
        '.kovo/lab.json, fix that, then retry; if not, update Kovo with `kovo setup --json`.'
      const down = [{ name: LAB_EXT_SERVICE, healthy: false, logTail: await ownLogTail(LAB_EXT_SERVICE) }]
      return failed('start', idp === null ? 'kovo' : 'compose_file', down, hint)
    }
    const unhealthy = states.some(s => s.health === 'unhealthy')
    const oom = await outOfMemory('The lab', [output(up), ...services.map(s => s.logTail.join('\n'))], true)
    if (oom.kind === 'out_of_memory') return failed(unhealthy ? 'health' : 'start', oom.fixBy, services, oom.hint)
    const stack = await diagnoseSupabaseStart(states, ownLogTail, () => (supabase.kind === 'on' ? skippedMigrations(repoDir, supabase) : []))
    if (stack.kind === 'failed')
      return failed('start', stack.fixBy, [{ name: stack.service, healthy: false, logTail: stack.logTail }], stack.hint, stack.fixes)
    // Images without a `build:` are pulled by `compose up` itself.
    const fault = unhealthy ? null : diagnoseRegistryFault('Starting the lab', up.stderr)
    if (fault?.kind === 'network') return failed('start', 'network', services, fault.hint)
    return failed(
      unhealthy ? 'health' : 'start',
      'compose_file',
      services,
      `The lab did not ${unhealthy ? 'become healthy' : 'start'}: ${lastLine(up)}. Fix ${shown} using the log tails, then retry.` +
        reusedVolumesNote(volumes),
    )
  }

  const sealed = await checkLabNetworksSealed(engine, model)
  if (sealed.kind === 'open') {
    // Never leave a lab running with a route out around the gate.
    const down = await lab(['-f', '-', 'down', '--remove-orphans'], { input: Buffer.from(override) })
    const left = down.code === 0 ? '' : ` Kovo could not stop it (${lastLine(down)}); run \`kovo lab down --json\` first.`
    return failed('start', 'kovo', [], sealed.reason + left)
  }
  stage('connecting Kovo to the lab')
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

  stage('waiting for the app to answer')
  const logTail = async service =>
    boundedLogTail(output(await lab(['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), '--no-color', service])))
  const settled = targets.length === 1 ? null : await settleEntry(ctx, engine, kovo.id, project, targets, deadline)
  if (settled?.kind === 'ambiguous')
    return { kind: 'needs_human', reason: settled.reason, candidates: settled.candidates, buildHosts: { kind: 'not_built' } }
  if (settled?.kind === 'silent') {
    const services = [...new Set(settled.candidates.map(c => c.service))]
    const tails = new Map()
    for (const service of services) tails.set(service, await logTail(service))
    const hint = silentEntryHint(await serviceStates(lab), tails, settled.candidates) + reusedVolumesNote(volumes)
    const failedList = services.map(name => ({ name, healthy: false, logTail: tails.get(name) }))
    const oom = await outOfMemory('The lab', [...tails.values()].map(t => t.join('\n')), true)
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
    const oom = await outOfMemory(service, [tail.join('\n')], true)
    if (oom.kind === 'out_of_memory') return failed('health', oom.fixBy, [{ name: service, healthy: false, logTail: tail }], oom.hint)
    return failed('health', fixBy, [{ name: service, healthy: false, logTail: tail }], hint + reusedVolumesNote(volumes))
  }

  // A labelled seed that signs accounts up through the app runs once the app answers: wait for it to exit.
  const seeds = await awaitLabelledOneShots(ctx, () => serviceStates(lab), labelled, deadline)
  if (seeds.kind === 'failed')
    return failed('start', 'compose_file', [{ name: seeds.service, healthy: false, logTail: await logTail(seeds.service) }], seeds.hint)

  if (emulate.probes.length > 0) {
    stage('checking that Emulate refuses bogus credentials')
    const proof = await probeEmulateCredentials(ctx, engine, { kovoId: kovo.id, project, probes: emulate.probes, deadline })
    egress.credentialChecks.push(...proof.checks)
    if (proof.kind === 'failed') {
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
  // The lab record, else the project setup registered (the record is gone after `kovo lab down` or a lost write), else
  // the server's project already seeded with this origin.
  const knownId = readLabRecord(input.home, project)?.projectId ?? input.knownProjectId
  const registered = await registerLabProject(input.rpc, knownId, origin, basename(repoDir), supabaseGateway(repoDir, supabase))
  if (registered.kind === 'failed') return failed('register', 'kovo', [], registered.reason)
  // The lab's Clerk Frontend API is the project's sign-in provider: personas sign in there, Kovo never scans it.
  const signIn = clerkSignIn(clerk)
  if (signIn !== null) {
    const provider = await registerLabSignIn(input.rpc, registered.projectId, signIn)
    if (provider.kind === 'failed') return failed('register', 'kovo', [], redactText(provider.reason))
  }
  // Kovo's browsers reach the faked vendor hosts through this gate, as the app does (`lab-vendor-routes.mjs`).
  const visited = vendorRoutesRequest(registered.projectId, transparent, entryGate, labIssuerHosts(signInFile))
  const routed = await registerLabVendorRoutes(input.rpc, visited)
  if (routed.kind === 'failed') return failed('register', 'kovo', [], redactText(routed.reason))
  const linked = await linkLabExt(engine, kovo.id, project, registered.projectId)
  if (linked.kind === 'failed') return failed('register', 'kovo', [], linked.reason)
  const restore = { args: base, override, service, network: network.name, alias, root: input.labRoot, composeFile: shown }
  writeLabRecord(input.home, project, { projectId: registered.projectId, origin, restore, hostPorts: [] })
  const copied = await copyRepo(ctx, engine, kovo.id, repoDir, registered.projectId)
  if (copied.kind === 'failed') return failed('register', 'kovo', [], copied.reason)

  const services = readyServices(await serviceStates(lab))
  const warnings = [...withoutOverriddenVendorKeys(prepared.warnings, model), ...signInWarnings(signInFile)]
  return {
    kind: 'ready', origin, projectId: registered.projectId, services, externalServices, warnings, blockedHosts: [],
    baseImageRegistries: [], credentialChecks: [],
    vendors: [...clerked.vendors, LAB_MAIL_REPORT, ...signInReports(signInFile), ...supabaseReports(supabase)],
    buildHosts: { kind: 'not_built' },
  }
}

/** Healthy/unhealthy per service from `compose ps`; a one-shot (Kovo's `kovo-trust`, a migration) that exited 0 is done.
 * @returns {LabService[]} */
export function readyServices(states) {
  const done = s => s.state === 'exited' && s.exitCode === 0
  return states.map(s => ({ name: s.service, healthy: (s.state === 'running' && (s.health === '' || s.health === 'healthy')) || done(s) }))
}

/** @returns {Promise<ReturnType<typeof parseComposePs>>} */
export async function serviceStates(lab) {
  const ps = await lab(['ps', '--all', '--format', 'json'])
  if (ps.code !== 0) return []
  return parseComposePs(ps.stdout).sort((a, b) =>
    String(a.service).localeCompare(String(b.service)),
  )
}

/** Every declared service with its health (a one-shot that exited 0 is done) and log tail; the failing compose output
 * when no container exists. */
async function failedServices(lab, model, states, up, oneShots) {
  const services = []
  for (const name of Object.keys(model.services).sort()) {
    const state = states.find(s => s.service === name)
    const healthy =
      state !== undefined &&
      ((state.state === 'running' && (state.health === '' || state.health === 'healthy')) ||
        completedOneShot(state, oneShots))
    const logs =
      state === undefined
        ? null
        : await lab(['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), '--no-color', name])
    services.push({
      name,
      healthy,
      logTail: boundedLogTail(logs === null ? up.stderr : output(logs)),
    })
  }
  return services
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

/**
 * Remove one lab: detach the Kovo server from its networks, then delete every container, network and volume
 * labelled with the lab's compose project, the anonymous volumes its containers mounted, the records of its fakes, and
 * the lab's CA. Works from engine labels alone, so it never re-reads a compose file.
 * @param {LabEngine} engine @param {string} home @param {string} project a `kovo-lab-*` compose project
 * @param {import('./lab-build.mjs').BuildCacheFate} buildCache `keep`: the next boot's image build reuses finished steps
 * @returns {Promise<LabDownResult>}
 */
export async function labDown(engine, home, project, buildCache) {
  if (!project.startsWith(LAB_PROJECT_PREFIX))
    return { kind: 'failed', project, reason: `${project} is not a Kovo lab.` }
  const removed = []
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'found') {
    const nets = Object.keys((await containerNetworks(engine, kovo.id)) ?? {})
    for (const net of nets.filter(n => n.startsWith(`${project}_`))) {
      const res = await engine.docker(['network', 'disconnect', net, kovo.id])
      if (res.code !== 0)
        return {
          kind: 'failed',
          project,
          reason: `Could not detach Kovo from ${net}: ${lastLine(res)}`,
        }
    }
  }
  const builder = await removeLabBuilder(engine, project, buildCache)
  if (builder.kind === 'failed') return { kind: 'failed', project, reason: builder.reason }
  if (builder.cache) removed.push('build cache')
  const filter = `label=${PROJECT_LABEL}=${project}`
  let mounted = /** @type {string[]} */ ([])
  for (const [what, list, remove] of [
    // The port relays first: they are not compose containers, and outliving the lab they keep its port open.
    ['port relay', ['ps', '-aq', '--filter', `label=${RELAY_LABEL}=${project}`], ['rm', '-f']],
    ['container', ['ps', '-aq', '--filter', filter], ['rm', '-f', '-v']],
    ['network', ['network', 'ls', '-q', '--filter', filter], ['network', 'rm']],
    ['volume', null, ['volume', 'rm', '-f']],
  ]) {
    // Volumes: the lab's labelled ones plus the anonymous ones its containers mounted (`lab-down-volumes.mjs`).
    const found = list === null ? await labVolumes(engine, project, mounted) : await listIds(engine, list)
    if (found.kind === 'failed') return { kind: 'failed', project, reason: `Could not list the lab's ${what}s: ${found.reason}` }
    const ids = found.names
    if (what === 'container') {
      const mounts = await mountedVolumes(engine, ids)
      if (mounts.kind === 'failed') return { kind: 'failed', project, reason: mounts.reason }
      mounted = mounts.names
    }
    if (ids.length === 0) continue
    const res = await engine.docker([...remove, ...ids])
    if (res.code !== 0)
      return {
        kind: 'failed',
        project,
        reason: `Could not remove the lab's ${what}s: ${lastLine(res)}`,
      }
    removed.push(`${ids.length} ${what}(s)`)
  }
  if (kovo.kind === 'found') {
    const records = await removeLabExt(engine, kovo.id, project, readLabRecord(home, project)?.projectId ?? null)
    if (records.kind === 'failed') return { kind: 'failed', project, reason: records.reason }
  }
  rmSync(recordPath(home, project), { force: true })
  removeLabCa(home, project)
  return { kind: 'down', project, removed }
}

/** @param {LabEngine} engine @param {string[]} list a `docker … -q` listing @returns {Promise<import('./lab-down-volumes.mjs').VolumeNames>} */
async function listIds(engine, list) {
  const res = await engine.docker(list)
  return res.code === 0 ? { kind: 'read', names: res.stdout.split(/\s+/).filter(Boolean) } : { kind: 'failed', reason: lastLine(res) }
}

/**
 * Remove every CLI-booted lab on the engine (`kovo uninstall`), and the build caches of labs taken down before.
 * @param {LabEngine} engine @param {string} home @returns {Promise<LabDownResult[]>}
 */
export async function labDownAll(engine, home) {
  const projects = new Set()
  for (const [list, label] of [
    [['ps', '-a'], PROJECT_LABEL],
    [['network', 'ls'], PROJECT_LABEL],
    [['volume', 'ls'], PROJECT_LABEL],
    [['ps', '-a'], RELAY_LABEL],
  ]) {
    const res = await engine.docker([...list, '--filter', `label=${label}`, '--format', `{{.Label "${label}"}}`])
    if (res.code !== 0)
      return [
        {
          kind: 'failed',
          project: LAB_PROJECT_PREFIX,
          reason: `Could not list labs: ${lastLine(res)}`,
        },
      ]
    for (const name of res.stdout.split(/\s+/))
      if (name.startsWith(LAB_PROJECT_PREFIX)) projects.add(name)
  }
  const cached = await buildCacheProjects(engine, LAB_PROJECT_PREFIX)
  if (cached.kind === 'failed') return [{ kind: 'failed', project: LAB_PROJECT_PREFIX, reason: cached.reason }]
  for (const project of cached.projects) projects.add(project)
  const results = []
  for (const project of [...projects].sort()) results.push(await labDown(engine, home, project, 'remove'))
  return results
}
