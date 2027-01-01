// Finding a Docker engine on a Mac (`macos.mjs`): the endpoints and docker clients to try, in order, and which pair is ready
// (engine, compose and buildx all answer). It only asks: nothing here installs, starts or changes an engine.
import { join } from 'node:path'
import { ENGINE_VERSION_ARGS, engineAnswer } from './docker-answer.mjs'
import { mirrorRegistryLogins } from './docker-registry-logins.mjs'
import { checkBuildx, checkCompose } from './docker-tools.mjs'
import { COLIMA_PROFILE, exists, firstLine, KOVO_ENGINE_SOURCE, log, macPaths, run } from './macos-host.mjs'
import { NOT_RESTARTED } from './sick-vm.mjs'

/**
 * @typedef {import('./macos-host.mjs').ExecResult} ExecResult
 * @typedef {import('./last-docker.mjs').LastDocker} LastDocker
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').Ready} Ready
 * @typedef {import('./macos-host.mjs').Reuse} Reuse
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 */

/**
 * A docker CLI + config pair: the user's own `docker` on PATH with the user's config (`system`) or with Kovo's private
 * config dir holding Kovo's pinned compose and buildx plugins (`system_managed`), or Kovo's pinned CLI with that dir
 * (`kovo`). Every variant names the engine with `--host`, so switching the config dir never loses the user's endpoint
 * (DOCKER_HOST or the active context's host, resolved through the user's own config in {@link candidateEndpoints}).
 * Kovo's config dir is set as `DOCKER_CONFIG` in the child's own env (`env DOCKER_CONFIG=<dir> docker ...`), never as
 * the `--config` flag: CLI plugins (compose, buildx) read DOCKER_CONFIG, not the parent's flag, so `docker compose
 * build --builder <name>` finds the builders `docker buildx create` made, and a DOCKER_CONFIG in the user's shell never
 * replaces Kovo's.
 * Before a command runs with Kovo's config dir, the user's registry logins are mirrored into it
 * ({@link mirrorRegistryLogins}), so private base-image pulls see the user's `docker login`.
 * @typedef {{ kind: 'system' } | { kind: 'system_managed', config: string, userConfig: string }
 *   | { kind: 'kovo', docker: string, config: string, userConfig: string }} DockerCli
 * @typedef {{ host: string, source: string }} Endpoint
 */
/** @param {DockerCli} cli @param {string} host @returns {string[]} */
export function cliArgv(cli, host) {
  switch (cli.kind) {
    case 'system':
      return ['docker', '--host', host]
    case 'system_managed':
      mirrorRegistryLogins(cli.userConfig, cli.config)
      return ['env', `DOCKER_CONFIG=${cli.config}`, 'docker', '--host', host]
    case 'kovo':
      mirrorRegistryLogins(cli.userConfig, cli.config)
      return ['env', `DOCKER_CONFIG=${cli.config}`, cli.docker, '--host', host]
    default:
      throw new Error(`unknown docker client ${JSON.stringify(cli)}`)
  }
}

/**
 * The sockets where a Docker on this Mac may answer, in the order setup tries them. The disk check reads the same list
 * (`sandbox-disk.mjs`). @param {Pick<RuntimeCtx, 'homedir' | 'env'>} ctx @returns {{ socket: string, source: string }[]}
 */
export function macDockerSockets(ctx) {
  const home = ctx.homedir()
  return [
    { socket: macPaths(ctx).kovoSocket, source: KOVO_ENGINE_SOURCE },
    { socket: join(home, '.docker', 'run', 'docker.sock'), source: 'Docker Desktop' },
    { socket: join(home, '.orbstack', 'run', 'docker.sock'), source: 'OrbStack' },
    { socket: join(home, '.colima', 'default', 'docker.sock'), source: 'Colima (default profile)' },
    { socket: '/var/run/docker.sock', source: '/var/run/docker.sock' },
  ]
}

/**
 * The endpoints where Kovo's Docker may be, in priority order (deduplicated): all for a first setup, else only those of the Docker
 * that Kovo last ran in. Kovo's own socket is Kovo's own Docker, also when DOCKER_HOST or a docker context names it.
 * @param {RuntimeCtx} ctx @param {LastDocker} last @returns {Promise<Endpoint[]>}
 */
export async function candidateEndpoints(ctx, last) {
  // It may answer there although no variable or context of this shell names it.
  if (last.kind === 'users' && last.host !== null) return [{ host: last.host, source: last.engine }]
  const own = `unix://${macPaths(ctx).kovoSocket}`
  const all = (await everyEndpoint(ctx)).map(e => (e.host === own ? { ...e, source: KOVO_ENGINE_SOURCE } : e))
  if (last.kind === 'none') return all
  return all.filter(({ host }) => (host === own) === (last.kind === 'own'))
}

/** @param {RuntimeCtx} ctx @returns {Promise<Endpoint[]>} */
async function everyEndpoint(ctx) {
  const out = []
  const host = ctx.env.DOCKER_HOST?.trim()
  if (host) out.push({ host, source: 'DOCKER_HOST' })
  const context = await run(ctx, 'docker', ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'])
  const contextHost = context.stdout.trim()
  if (context.code === 0 && contextHost) out.push({ host: contextHost, source: 'docker context' })
  for (const { socket, source } of macDockerSockets(ctx)) {
    if (await exists(ctx, socket)) out.push({ host: `unix://${socket}`, source })
  }
  const seen = new Set()
  return out.filter(c => !seen.has(c.host) && seen.add(c.host))
}

/**
 * Does this docker client run at all? It says its version without an engine. A damaged one has no exit code of its own: the shell
 * that `env` falls back to runs an empty file as a script that succeeds, and macOS kills a program that is cut off.
 * @param {RuntimeCtx} ctx @param {string} cmd @param {string[]} base
 */
async function clientRuns(ctx, cmd, base) {
  const res = await run(ctx, cmd, [...base, '--version'])
  return res.code === 0 && res.stdout.trim() !== ''
}

/** What a failed command of a docker client said. @param {ExecResult} res */
const said = res => firstLine(res.stderr) || firstLine(res.stdout) || (res.code === 0 ? 'it says nothing' : `exit ${res.code}`)

/**
 * @typedef {{ kind: 'needs_program', program: keyof typeof import('./macos-programs.mjs').CLIENT_PROGRAMS, endpoint: Endpoint,
 *   cli: DockerCli, why: string }} NeedsProgram
 *   Not the engine is the problem but a program on this Mac: no client has a `program` that runs (`why`: what it said). `cli`: the
 *   client that got furthest. Where `program` is a plugin, Docker answers it.
 * @typedef {Ready | NeedsProgram | { kind: 'none' }} EngineProbe `none`: no engine answers
 */

/**
 * The first endpoint where `docker info` and `docker compose version` succeed through one of `clis`; it is ready when
 * `docker buildx version` also runs through one of them. A lower-priority endpoint never replaces the user's engine
 * because its client lacks buildx, or has a compose or buildx too old for a lab: Kovo repairs the client instead
 * ({@link repairClient}). It does the same for Kovo's own VM when docker or compose does not run: that says nothing about the VM.
 * A first setup passes over an engine of the user's without compose; where Kovo already runs in it, Kovo adds compose too.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {DockerCli[]} clis @param {LastDocker} last @returns {Promise<EngineProbe>}
 */
export async function probeEngine(ctx, paths, clis, last) {
  const endpoints = await candidateEndpoints(ctx, last)
  log(ctx, `engine candidates: ${endpoints.map(e => `${e.source}=${e.host}`).join(', ') || 'none'}`)
  for (const endpoint of endpoints) {
    /** @type {NeedsProgram | null} what is missing for the client that got furthest */
    let lacks = null
    let asked = false
    for (const cli of clis) {
      const needs = (program, res) => {
        lacks = { kind: 'needs_program', program, endpoint, cli, why: said(res) }
      }
      const [cmd, ...base] = cliArgv(cli, endpoint.host)
      const info = await run(ctx, cmd, [...base, ...ENGINE_VERSION_ARGS])
      const engine = engineAnswer(info)
      if (engine.kind === 'silent') {
        if (await clientRuns(ctx, cmd, base)) asked = true
        else if (lacks === null) needs('docker', info)
        continue
      }
      asked = true
      const composeVersion = await run(ctx, cmd, [...base, 'compose', 'version', '--short'])
      if (composeVersion.code !== 0) {
        log(ctx, `${endpoint.source}: engine ${engine.version} answers but docker compose is unavailable via ${cli.kind} CLI`)
        if (lacks?.program !== 'buildx') needs('compose', composeVersion)
        continue
      }
      const buildx = await run(ctx, cmd, [...base, 'buildx', 'version'])
      if (buildx.code !== 0) {
        log(ctx, `${endpoint.source}: engine ${engine.version} answers but docker buildx does not run via ${cli.kind} CLI`)
        needs('buildx', buildx)
        continue
      }
      // The repair of buildx puts Kovo's compose beside it.
      const old = [checkCompose(composeVersion.stdout), checkBuildx(buildx.stdout, composeVersion.stdout)].find(c => c.kind === 'too_old')
      if (old?.kind === 'too_old') {
        log(ctx, `${endpoint.source}: engine ${engine.version} answers but the ${cli.kind} CLI is too old for a lab: ${old.reason}`)
        needs('buildx', { stdout: old.reason, stderr: '', code: 0 })
        continue
      }
      log(ctx, `using ${endpoint.source} (${endpoint.host}) via ${cli.kind} CLI, engine ${engine.version}, ` +
        `compose ${composeVersion.stdout.trim()}, ${firstLine(buildx.stdout)}`)
      const reuse = endpoint.source === KOVO_ENGINE_SOURCE ? reusedVm(paths, 'is already running') : FRESH
      return readyFor(endpoint, cli, reuse)
    }
    // A client that ran and got no answer: the engine is what does not work.
    if (lacks === null || (lacks.program === 'docker' && asked)) continue
    const kovoIsThere = last.kind === 'users' && lacks.program === 'compose'
    if (lacks.program === 'buildx' || kovoIsThere || endpoint.host === `unix://${paths.kovoSocket}`) return lacks
  }
  return { kind: 'none' }
}

/** @type {Reuse} */
export const FRESH = Object.freeze({ kind: 'fresh' })

/**
 * Plain-words notice for a Kovo VM an earlier install left behind: its data disk (and the old Kovo server database
 * on it) comes back with it, so the user learns how to start clean instead of being surprised later.
 * @param {MacPaths} paths @param {string} state @returns {Reuse}
 */
export function reusedVm(paths, state) {
  return {
    kind: 'reused',
    notice:
      `Reusing the Kovo sandbox VM from an earlier install (Colima profile "${COLIMA_PROFILE}" ${state}, VM files in ` +
      `${paths.colimaProfileDir}). Its Docker data, including any earlier Kovo projects and settings, is kept. For a ` +
      'clean start, run `kovo uninstall --purge`, which deletes the VM or says how you can, then install again.',
  }
}

/** @param {Reuse} reuse @returns {Ready} */
export function readyFor(endpoint, cli, reuse) {
  const prefix = cliArgv(cli, endpoint.host)
  return {
    kind: 'ready',
    engine: endpoint.source,
    dockerHost: endpoint.host,
    reuse,
    restart: NOT_RESTARTED,
    dockerArgv: args => [...prefix, ...args],
    composeArgv: args => [...prefix, 'compose', ...args],
  }
}

/** The user's client first, then (once Kovo installed its buildx) that client with Kovo's config, then Kovo's CLI. */
export async function availableClis(ctx, paths) {
  /** @type {DockerCli[]} */
  const clis = [{ kind: 'system' }]
  if (await exists(ctx, paths.buildx)) clis.push({ kind: 'system_managed', config: paths.dockerConfig, userConfig: paths.userDockerConfig })
  if (await exists(ctx, paths.docker)) {
    clis.push({ kind: 'kovo', docker: paths.docker, config: paths.dockerConfig, userConfig: paths.userDockerConfig })
  }
  return clis
}
