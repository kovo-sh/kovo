// @ts-check
// Finding a Docker engine on Linux: which one answers, with which client, and what it lacks. Only looks: nothing is installed,
// started or stopped here (`linux.mjs` does that).
import { join } from 'node:path'
import { ENGINE_VERSION_ARGS, engineAnswer, NO_CLIENT, notStarted } from './docker-answer.mjs'
import { BUILDX_VERSION, COMPOSE_VERSION, DOCKER_VERSION, managedDocker, programRuns } from './linux-clients.mjs'
import { engineEnv } from './linux-engine.mjs'
import { NEVER_RAN, usersDockerMissing, usersDockerSilent } from './last-docker.mjs'
import { answeringFolder, engineRunsOn, isSideFolder, sameFolder } from './linux-engine-folder.mjs'
import { exists, identity, linuxArch, linuxPaths, readOrNull, run, runtimeDir } from './linux-host.mjs'
import { chromiumFix, describeBlocked, hostFixes, userThenSetup } from './linux-root-fixes.mjs'

/**
 * @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {import('./linux.mjs').Remediation} Remediation
 * @typedef {import('./linux.mjs').Ready} Ready
 * @typedef {import('./linux.mjs').DetectResult} DetectResult
 */

/** Which docker CLI to drive: the system one unless it is a podman shim, else ours when installed. */
async function dockerClients(ctx) {
  const p = linuxPaths(ctx.homedir)
  const clients = []
  let podman = false
  const sys = await run(ctx, 'docker', ['--version'])
  if (sys.code === 0 && /podman/i.test(sys.stdout)) podman = true
  else if (sys.code === 0) clients.push('docker')
  if (await exists(ctx, p.docker)) clients.push(p.docker)
  if (!podman) podman = (await run(ctx, 'podman', ['--version'])).code === 0
  return { clients, podman }
}

/**
 * Readiness with a known engine + compose, as the Ready ADT. `docker` is the client argv prefix; compose defaults to
 * its plugin.
 * @param {Ready['engine']} engine @param {string | null} dockerHost @param {string[]} docker @param {string[]} [compose] @returns {Ready}
 */
export function ready(engine, dockerHost, docker, compose = [...docker, 'compose']) {
  return { kind: 'ready', engine, dockerHost, dockerArgv: args => [...docker, ...args], composeArgv: args => [...compose, ...args] }
}

/**
 * The argv prefix of a docker client: Kovo's own through {@link managedDocker}, the system one as is.
 * @param {ReturnType<typeof linuxPaths>} p @param {string} client `docker` or Kovo's pinned CLI path
 */
export const clientArgv = (p, client) => (client === p.docker ? managedDocker(p) : [client])
/** Who runs Kovo's programs with this docker client. @param {ReturnType<typeof linuxPaths>} p @param {string} client */
export const clientUser = (p, client) => (client === p.docker ? 'kovo_docker' : 'other_docker')

/** The caller-configured Docker CLI used by existing standalone stack installations. */
export const systemDocker = () => ready('docker', null, ['docker'])

const PODMAN_NOTE =
  'Podman is installed but Kovo cannot use it yet (it rejects Kovo\'s seccomp profile); Kovo installs rootless Docker side by side.'

/**
 * @typedef {Ready
 *   | { kind: 'needs_compose' | 'needs_buildx', engine: Ready['engine'], endpoint: string | null, client: string }
 *   | { kind: 'stopped' }
 *   | { kind: 'absent', podman: boolean }
 *   | { kind: 'users_down' }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[] }} Probe `users_down`: Kovo runs in the user's own Docker, and
 *   that does not answer
 */

/**
 * Where the Docker that Kovo last ran in may answer; null is the CLI default. Any other Docker can take a question and never answer it.
 * @param {import('./last-docker.mjs').LastDocker} last @param {string[]} rootless the sockets of rootless Docker
 * @returns {(string | null)[]}
 */
function endpointsOf(last, rootless) {
  // Kovo's own answers only there.
  if (last.kind === 'own') return rootless
  // The user can have several Dockers, and each of the others is not the recorded one.
  if (last.kind === 'users' && last.host !== null) return [last.host]
  return [null, 'unix:///var/run/docker.sock', ...rootless]
}

/**
 * Find a working Docker engine: the CLI default (DOCKER_HOST / active context), `/var/run/docker.sock`, then
 * the rootless socket under the runtime dir. Ready needs a compose too (plugin, or Kovo's pinned binary). An engine of
 * Kovo's that does not serve Kovo's data ({@link isSideFolder}) is none: what a user makes in it would be lost. Once Kovo ran in
 * one of them (`last`), the others are none either: while that is Kovo's own they are not asked, and one of the user's whose address
 * is recorded is asked only there. Whose an engine is, its data folder says: each client can reach each of them.
 * @param {RuntimeCtx} ctx @param {import('./last-docker.mjs').LastDocker} last
 * @returns {Promise<Probe>}
 */
export async function probe(ctx, last) {
  const p = linuxPaths(ctx.homedir)
  if ((await linuxArch(ctx)) === null) {
    return blocked('Kovo\'s rootless Docker supports x86_64 and aarch64 Linux only.', 'Install Docker Engine yourself, then re-run setup')
  }
  const { uid } = await identity(ctx)
  const recorded = await recordedEngineDir(ctx)
  const rootlessDirs = new Set([await runtimeDir(ctx, uid), ...(recorded === null ? [] : [recorded])])
  const { clients, podman } = await dockerClients(ctx)
  const rootless = [...rootlessDirs].map(dir => `unix://${join(dir, 'docker.sock')}`)
  const endpoints = endpointsOf(last, rootless)
  for (const client of clients) {
    const [cmd, ...base] = clientArgv(p, client)
    for (const endpoint of endpoints) {
      const env = engineEnv(ctx, endpoint)
      const info = await run(ctx, cmd, [...base, ...ENGINE_VERSION_ARGS], env)
      if (engineAnswer(info).kind === 'silent') continue
      const folder = await answeringFolder(ctx, [cmd, ...base], env)
      if (folder !== null && isSideFolder(p, folder)) {
        ctx.log(`linux runtime: the engine at ${endpoint ?? 'CLI default endpoint'} serves ${folder}, not Kovo's data; not using it`)
        continue
      }
      const own = folder === null ? client === p.docker : sameFolder(folder, p.dataRoot)
      const engine = own ? 'kovo-rootless-docker' : 'docker'
      if (last.kind !== 'none' && own !== (last.kind === 'own')) {
        ctx.log(`linux runtime: ${engine} at ${endpoint ?? 'CLI default endpoint'} is not the Docker that Kovo runs in; not using it`)
        continue
      }
      ctx.log(`linux runtime: ${engine} engine answers via ${endpoint ?? 'CLI default endpoint'}`)
      if (client === p.docker) {
        const lacks = await lackedPlugin(ctx)
        return lacks === null ? ready(engine, endpoint, clientArgv(p, client)) : { kind: lacks, engine, endpoint, client }
      }
      if ((await run(ctx, cmd, [...base, 'compose', 'version'], env)).code === 0) return ready(engine, endpoint, [client])
      if (!(await programRuns(ctx, 'other_docker', 'compose'))) return { kind: 'needs_compose', engine, endpoint, client }
      return ready(engine, endpoint, [client], [p.compose])
    }
  }
  if (last.kind === 'users') return { kind: 'users_down' }
  if ((await readOrNull(ctx, p.manifest)) !== null && (await programsThere(ctx, p))) return { kind: 'stopped' }
  return { kind: 'absent', podman }
}

/**
 * The Docker that answers, by a client that lacks a plugin or has it damaged.
 * @param {RuntimeCtx} ctx @param {Extract<Probe, { kind: 'needs_compose' | 'needs_buildx' }>} found
 */
const withoutPlugin = (ctx, found) =>
  ready(found.engine, found.endpoint, clientArgv(linuxPaths(ctx.homedir), found.client))

/**
 * The Docker that answers now, for a stop of the Kovo in it. Only looks: nothing is started or prepared.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<{ kind: 'none' } | { kind: 'answers', engine: Ready } | { kind: 'no_compose', engine: Ready }
 *   | { kind: 'unknown', reason: string }>} `no_compose`: `engine` can run docker commands, and no compose ones; `unknown`: Kovo
 *   could not look
 */
export async function engineThatAnswers(ctx) {
  const found = await probe(ctx, NEVER_RAN)
  switch (found.kind) {
    case 'ready':
      return { kind: 'answers', engine: found }
    case 'needs_buildx':
    case 'needs_compose':
      // Only a build needs buildx.
      return { kind: found.kind === 'needs_buildx' ? 'answers' : 'no_compose', engine: withoutPlugin(ctx, found) }
    case 'stopped':
    case 'absent':
    case 'users_down':
      return { kind: 'none' }
    case 'blocked':
      return { kind: 'unknown', reason: found.reason }
    default:
      return assertNever(found)
  }
}

/**
 * Is Kovo's own engine off, and the one that a start or an install would start? Not while a Docker answers that Kovo would use, also when
 * a client program is missing for it, and not while Kovo's own runs without an answer: a start only waits for that one. Only looks.
 * @param {RuntimeCtx} ctx @param {import('./last-docker.mjs').LastDocker} last @returns {Promise<boolean>}
 */
export async function ownEngineOff(ctx, last) {
  const found = await probe(ctx, last)
  switch (found.kind) {
    case 'stopped':
    case 'absent': {
      const { dataRoot } = linuxPaths(ctx.homedir)
      if (await engineRunsOn(ctx, dataRoot)) return false
      // An install puts the programs back and starts the engine on the data that is there. Without data there is nothing to start in it.
      return found.kind === 'stopped' || last.kind === 'own' || exists(ctx, dataRoot)
    }
    case 'ready':
    case 'needs_buildx':
    case 'needs_compose':
    case 'users_down':
      return false
    case 'blocked':
      // Kovo could not look. The one that is on record counts as off.
      return last.kind === 'own'
    default:
      return assertNever(found)
  }
}

/** Are the programs the engine starts with there, and does the docker that asks it run? The install record alone can outlive them. */
async function programsThere(ctx, p) {
  for (const path of [p.docker, p.dockerd, p.dockerdRootless, p.rootlesskit]) if (!(await exists(ctx, path))) return false
  return programRuns(ctx, 'kovo_docker', 'docker')
}

/**
 * What Kovo's own client lacks, or has damaged: compose, or the buildx that lab boot builds with (`lab-build.mjs`).
 * @param {RuntimeCtx} ctx @returns {Promise<'needs_compose' | 'needs_buildx' | null>}
 */
export async function lackedPlugin(ctx) {
  if (!(await programRuns(ctx, 'kovo_docker', 'compose'))) return 'needs_compose'
  return (await programRuns(ctx, 'kovo_docker', 'buildx')) ? null : 'needs_buildx'
}

/** For a first setup. @param {RuntimeCtx} ctx @returns {Promise<DetectResult>} */
export const detect = async ctx => describe(ctx, await probe(ctx, NEVER_RAN))

/**
 * The Docker that Kovo runs in, for a command that only looks.
 * @param {RuntimeCtx} ctx @param {import('./last-docker.mjs').LastDocker} last
 * @returns {Promise<Ready | import('./docker-answer.mjs').NotStarted>}
 */
export async function look(ctx, last) {
  const found = await probe(ctx, last)
  switch (found.kind) {
    case 'ready':
      return found
    case 'needs_compose':
    case 'needs_buildx':
      return withoutPlugin(ctx, found)
    case 'users_down':
      return usersDockerSilent()
    case 'blocked':
      return notStarted(found.reason.replace(/\.$/, ''))
    case 'stopped':
    case 'absent': {
      if (!(await engineRunsOn(ctx, linuxPaths(ctx.homedir).dataRoot))) return notStarted("Kovo's Docker is off")
      return notStarted(`Kovo's Docker is on, and ${(await programRuns(ctx, 'kovo_docker', 'docker')) ? 'it does not answer' : NO_CLIENT}`)
    }
    default:
      return assertNever(found)
  }
}

/** @param {RuntimeCtx} ctx @param {Probe} found @returns {Promise<DetectResult>} */
export async function describe(ctx, found) {
  switch (found.kind) {
    case 'ready':
    case 'blocked':
      return found
    case 'users_down':
      return usersDockerMissing()
    case 'needs_compose':
    case 'needs_buildx':
    case 'stopped':
    case 'absent': {
      // Report every one-time root step up front, before any download or engine start.
      const engineRuns = found.kind === 'needs_compose' || found.kind === 'needs_buildx'
      const fixes = engineRuns ? await chromiumFix(ctx) : await hostFixes(ctx, await identity(ctx))
      if (fixes.kind === 'blocked') return describeBlocked(fixes)
      const plan = missingPlan(found)
      if (fixes.steps.length === 0) return { kind: 'missing', plan }
      return { kind: 'missing', plan: `${plan} One-time root step first (one script, one password): ${fixes.reasons.join('; ')}.` }
    }
    default:
      return assertNever(found)
  }
}

/** @param {Extract<Probe, { kind: 'needs_compose' | 'needs_buildx' | 'stopped' | 'absent' }>} found */
function missingPlan(found) {
  switch (found.kind) {
    case 'needs_compose':
      return `Docker works but has no compose that runs; Kovo will install docker compose v${COMPOSE_VERSION}.`
    case 'needs_buildx':
      return `Kovo's docker buildx plugin is missing or does not run; Kovo will reinstall docker buildx v${BUILDX_VERSION}.`
    case 'stopped':
      return 'Kovo\'s rootless Docker is installed but not running; Kovo will start it.'
    case 'absent': {
      const plan = `Kovo will install rootless Docker ${DOCKER_VERSION} into ~/.kovo/runtime/docker (no sudo needed).`
      return found.podman ? `${PODMAN_NOTE} ${plan}` : plan
    }
    default:
      return assertNever(found)
  }
}

/** The background dockerd's recorded runtime dir. @returns {Promise<string | null>} */
export async function recordedEngineDir(ctx) {
  const dir = (await readOrNull(ctx, linuxPaths(ctx.homedir).engineDir))?.trim()
  return dir ? dir : null
}

/** @param {never} value @returns {never} */
function assertNever(value) {
  throw new Error(`unhandled runtime probe: ${JSON.stringify(value)}`)
}

/** @param {string} reason @param {string} title @returns {Extract<Probe, { kind: 'blocked' }>} */
export function blocked(reason, title) {
  return { kind: 'blocked', reason, remediation: userThenSetup(title) }
}
