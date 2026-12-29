// The user's sandbox engine and the names of a lab on it, shared by every `kovo lab` command: the compose project and
// host alias of a lab, the minimal environment lab compose runs with, and the RPC binding to the local Kovo server.
import { createHash } from 'node:crypto'
import { basename, join } from 'node:path'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { RpcError, rpcCall } from './rpc.mjs'
import { resolveStackConfig, runCompose, runStackDocker } from './stack.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 */

export { LAB_PROJECT_PREFIX }

/** Default agent-written compose file, relative to the repo. */
export const LAB_COMPOSE_FILE = join('.kovo', 'lab.compose.yml')
/**
 * Mirror of a registered server budget (`src/server/run-safety-budgets.ts`), pinned equal by
 * `tests/cli-lab-boot.test.ts`: LAB_BOOT_WAIT_MS = LAB_COLD_BOOT_DISCOVERY_MAX_MS (one wall clock for start + HTTP
 * health). The log tail and probe mirrors live in `lab-network.mjs`.
 */
export const LAB_BOOT_WAIT_MS = 300_000
/** Label marking a lab project's port relay containers on the Kovo VM (`lab-vm.mjs`); `labDown` removes them too. */
export const RELAY_LABEL = 'sh.kovo.lab-relay'
/**
 * Host variables the engine CLI and the runtime adapter need (matched case-insensitively for Windows). Every other one could change
 * what a lab file says. On Windows the docker client looks for its plug-ins, compose and buildx among them, in the user's `.docker`
 * and below `ProgramFiles`, where Docker Desktop puts them; an older client below `ProgramData` too (docker/cli,
 * `cli-plugins/manager/manager_windows.go`: still in 29.0.0, gone in 29.10.2). Certificates of registries are below `ProgramData`.
 */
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
  'PROGRAMFILES',
  'PROGRAMDATA',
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

/** @param {any} ctx CLI context @returns {LabEngine['sandbox']} */
export const sandboxOf = ({ homedir, runner, env, now, sleep, err }) => ({ homedir, runner, env, now, sleep, err })

/**
 * The user's sandbox engine as the Kovo stack drives it (same runtime adapter, socket and WSL env forwarding).
 * @param {object} ctx CLI context (may carry `stackRuntime`) @param {string} home Kovo home
 * @param {ReturnType<typeof resolveStackConfig>} [config] the stack's, when the caller has it
 * @returns {LabEngine}
 */
export function labEngine(ctx, home, config = resolveStackConfig(ctx, home)) {
  return {
    kovoProject: config.project,
    docker: (args, options = {}) => runStackDocker(ctx, config, args, options),
    compose: (args, options = {}) => runCompose(ctx, config, args, { ...options, env: labComposeEnv(ctx.env, options.env ?? {}) }),
    sandbox: sandboxOf(ctx),
  }
}

/**
 * Stop a lab's services, each before those it depends on. Compose knows them by the project alone, so it gets no file of the lab,
 * and is told not to look for a `.env` in the folder the command runs in: it would refuse to stop the lab over a broken line there.
 * What it says is not passed on: `docker stop` comes next and says what still runs.
 * @param {Pick<LabEngine, 'compose'>} engine @param {string} project @returns {Promise<void>}
 */
export async function stopInOrder(engine, project) {
  await engine.compose(['-p', project, 'stop'], { env: { COMPOSE_DISABLE_ENV_FILE: '1' } })
}

/**
 * Ask Compose for its version. It gets no file and no key of the lab, and no `.env` of the folder it runs in: when this fails, it is
 * never the lab file's fault, and its words hold no secret.
 * @param {Pick<LabEngine, 'compose'>} engine
 */
export function askComposeVersion(engine) {
  return engine.compose(['version', '--short'], { env: { COMPOSE_DISABLE_ENV_FILE: '1' } })
}

/**
 * Stop the containers of a lab that Kovo refuses: what an earlier start left running is that lab too. They stay, with their data and
 * their logs. A container that Docker always starts again would come back with the computer, also after a stop, so from here on
 * Docker leaves it stopped then.
 * @param {Pick<LabEngine, 'docker'>} engine @param {string} project
 * @returns {Promise<string>} what to add to the reason, '' when nothing ran
 */
export async function stopRefusedLab(engine, project) {
  const cannot = (/** @type {import('./lab-network.mjs').RunResult} */ res) =>
    ` Kovo could not stop the lab that still runs (${lastLine(res)}): run \`kovo lab down --json\`, which also deletes its data.`
  const listed = await engine.docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (listed.code !== 0) return cannot(listed)
  const all = listed.stdout.split(/\s+/).filter(Boolean)
  if (all.length === 0) return ''
  const read = await engine.docker(['inspect', '--type', 'container', '--format', '{{.Id}} {{.HostConfig.RestartPolicy.Name}} {{.State.Status}}', ...all])
  if (read.code !== 0) return cannot(read)
  const rows = read.stdout.split('\n').map(line => line.trim().split(' ')).filter(([id]) => id)
  const always = rows.filter(([, policy]) => policy === 'always').map(([id = '']) => id)
  const updated = always.length === 0 ? null : await engine.docker(['update', '--restart', 'unless-stopped', ...always])
  const running = rows.filter(([, , status]) => !['created', 'exited', 'dead'].includes(status ?? '')).map(([id = '']) => id)
  if (running.length > 0) {
    // All at once, not each after those that need it: that could take ten seconds for each.
    const stopped = await engine.docker(['stop', ...running])
    if (stopped.code !== 0) return cannot(stopped)
  }
  if (updated !== null && updated.code !== 0) return cannot(updated)
  return running.length === 0 ? '' : ' Kovo stopped the lab, which was still running; its data stays.'
}

/**
 * Start a container that Kovo describes itself. Compose reads the description on standard input: `docker run` would need the
 * container's program and config on its command line, which Windows limits (`windows-command-line.mjs`). No file of a lab is
 * read, and no `.env` of the folder this runs in ({@link stopInOrder}).
 * @param {Pick<LabEngine, 'compose'>} engine @param {string} project a compose project of its own
 * @param {{ services: Record<string, object>, networks: Record<string, object> }} file
 */
export const startOwn = (engine, project, file) =>
  engine.compose(['-p', project, '-f', '-', 'up', '-d', '--no-build'], {
    input: Buffer.from(JSON.stringify(file)),
    env: { COMPOSE_DISABLE_ENV_FILE: '1' },
  })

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
