// Docker Compose lifecycle for the README topology (kovo + docker-socket-proxy with EXEC=0).
//
// The commands and `startStack`. The files of the Kovo home are in `stack-files.mjs`, the engine and compose calls in
// `stack-engine.mjs`, the Docker preflights in `stack-preflight.mjs`; their public members are re-exported here.
import { existsSync } from 'node:fs'
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { remoteDashboardSteps } from './setup-ready.mjs'
import {
  compose, composeUpFailure, dockerFailure, engineHome, isOwnEngine, nameStack, requireStack, resolveStackConfig, runCompose,
  runStackDocker, stackDockerSocket, stackRuntime, stoppedDistroError,
} from './stack-engine.mjs'
import {
  COPY_GATE_SERVICE, SERVICES, dataVolumeName, materializeStack, renderLocalLabFile, renderPinFile, stackPaths, writeAtomic, writeState,
} from './stack-files.mjs'
import { onlyOtherKovo, readEngine } from './stack-owner.mjs'
import { assertChromiumSandbox, assertDockerPreflights } from './stack-preflight.mjs'
import { pullProxyImage, pullStackImages } from './stack-pull.mjs'
import { maybePrintUpdateHint } from './stack-release.mjs'
import { isRemoteSession } from './openrouter-auth.mjs'
import { redactText } from './fix-prompt.mjs'
import { LAB_BOOT_LOG_TAIL_LINES, output, PROJECT_LABEL } from './lab-network.mjs'
import { hasCopyGate } from './lab-copy-gate.mjs'
import { labEngine } from './lab-engine.mjs'
import { emitWithNews, takeLabNews } from './lab-news.mjs'
import { stopRunningLabs } from './lab-stop.mjs'
import { holdAndTell, labsOffWarnings } from './lab-without-record.mjs'
import { labsComingBack } from './nested-labs.mjs'
import { allowWslUp, keepThisWslUp, letThisWslStop, offSinceDown } from './runtime/index.mjs'
import { closeSandboxFolders } from './sandbox-folders.mjs'
import { machineStopText, offText, stopOwnMachine } from './sandbox-stop.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, isQuestion, STATE_FILE, parseIntOption, readState } from './util.mjs'
import {
  ServerMismatchError, assertImagePin, assertServerPin, nearestImageWarning, serverMismatchEnvelope, errorFixes,
} from './server-pin.mjs'
import {
  DEGRADED_DOCKER_HINT, checkHealth, degradedDockerRemediation, describeHealth, mintPairingLink, normalizeServerUrl, resolveHome,
  writeSession, TOKEN_RE,
} from './rpc.mjs'

/**
 * @typedef {(status: string, message: string, data?: object, fixes?: { text: string, command: string | null }[]) => number} Emit
 *   the one envelope of a `--json` call (`agentCommand` in `runs.mjs`)
 */

export { STATE_FILE, readState }
export {
  BUNDLED_COMPOSE, BUNDLED_COPIES, BUNDLED_SECCOMP, COMPOSE_FILE, COPIES_NETWORKS, COPIES_VOLUMES, COPY_GATE_SERVICE, DEFAULT_BIND,
  DEFAULT_PORT, DEFAULT_PROJECT, LOCAL_LAB_FILE, PIN_FILE,
  SECCOMP_FILE, SERVICES, USER_OVERRIDE_FILE, dataVolumeName, localLabConsent, materializeStack, pulledImages, readDotEnv,
  recordPulledImage, renderLocalLabFile, renderPinFile, scratchVolumeName, stackPaths, writeAtomic, writeState,
} from './stack-files.mjs'
export {
  ManagedEngineError, UsersDockerDownError, compose, composeArgs, composeEnv, composeUpFailure, dockerFailure, engineHome, isOwnEngine,
  managedEngineError, nameStack, noUserSessionError, requireStack, resolveStackConfig, runCompose, runStackDocker, stackDockerSocket, stackRuntime,
  stoppedDistroError,
} from './stack-engine.mjs'
export {
  MIN_DOCKER_API_VERSION, assertChromiumSandbox, assertDockerPreflights, checkChromiumSandbox, checkDockerApiVersion,
  evaluateDockerApiVersion,
} from './stack-preflight.mjs'
export { pullProxyImage, pullStackImages }

/**
 * Write the consent overlay and recreate the `kovo` service through the normal `kovo up` path (the image this CLI
 * pins, same port and bind), waiting for /health. Callers invoke it only when the running server lacks the opt-in, so it
 * runs once. A tag an older CLI saved is not passed on: after a reinstall it would name a server this CLI refuses. Nobody asked for
 * this restart, so it turns private copies neither on nor off, whatever switch the command that needs it was given.
 * @returns {ReturnType<import('./lab-network.mjs').EnableLocalLab>}
 */
export async function enableLocalLab(ctx, home) {
  writeAtomic(stackPaths(home).localLab, renderLocalLabFile())
  try {
    await startStack({ ...ctx, env: { ...ctx.env, KOVO_LAB_COPIES: hasCopyGate(home) ? '1' : '' } }, { json: true, dir: home })
    return { kind: 'enabled' }
  } catch (error) {
    if (isQuestion(error)) throw error
    const hint = error instanceof CliError && error.hint ? ` ${error.hint}` : ''
    const message = String(error?.message ?? error).replace(/\.$/, '')
    const reason = redactText(`Kovo could not restart with local labs enabled: ${message}.${hint}`, { max: Number.POSITIVE_INFINITY })
    return { kind: 'failed', reason, fixes: errorFixes(error) }
  }
}

/** Read the owner session token from the running `kovo` container (`/data/local-session`). */
export async function readContainerSessionToken(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/local-session'])
  const token = String(res.stdout ?? '').trim()
  if (res.code !== 0 || !TOKEN_RE.test(token)) {
    const failure = 'Could not read the Kovo session from the running container'
    throw await stoppedDistroError(ctx, config, failure) ?? new CliError(`${failure}.`, {
      hint: 'Is the stack running? Check `kovo status` / `kovo logs`.',
    })
  }
  return token
}

/** Read the per-start bootstrap secret (fallback when pairing links cannot be minted). */
async function readContainerBootstrap(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/bootstrap'])
  const secret = String(res.stdout ?? '').trim()
  return res.code === 0 && TOKEN_RE.test(secret) ? secret : null
}

/**
 * Poll /health until `ok` or the timeout. Connection errors and non-degraded failures (still starting) are retried;
 * a definite `degraded` body (the server is up but docker-proxy cannot reach the engine) returns at once.
 */
export async function waitForHealth(ctx, conn, timeoutSec) {
  const deadline = ctx.now() + timeoutSec * 1000
  let last
  for (;;) {
    last = await checkHealth(ctx, conn, { timeoutMs: 3_000 })
    if (last.ok || last.degraded) return last
    if (ctx.now() >= deadline) return last
    await ctx.sleep(ctx.pollMs ?? 1_000)
  }
}

/** Mint a one-click pairing link (and persist the CLI session) for the local stack. */
export async function loginLocal(ctx, config, { save = true, token, bootstrapFallback = true } = {}) {
  const sessionToken = token ?? await readContainerSessionToken(ctx, config)
  const conn = { url: config.url, origin: config.origin, token: sessionToken }
  let pairing
  try {
    pairing = await mintPairingLink(ctx, conn)
  } catch (error) {
    const secret = bootstrapFallback ? await readContainerBootstrap(ctx, config) : null
    if (!secret) throw error
    pairing = { url: `${config.origin}/?bootstrap=${secret}`, expiresAt: null, ttlSeconds: null, kind: 'bootstrap' }
  }
  const sessionFile = save ? writeSession(config.home, { url: config.url, origin: config.origin, token: sessionToken }) : null
  return { pairing, sessionFile }
}

/**
 * Refuse a running server that is not the pinned image (`assertServerPin`), and record the verified pair for
 * `kovo status`. @returns {Promise<{ pinned: import('./version.mjs').ServerPin, running: object }>}
 */
export async function recordServerPin(ctx, config, flags) {
  const { pin, running } = await assertServerPin(ctx, config, flags)
  writeState(config.home, { server: { pinned: pin, running } })
  return { pinned: pin, running }
}

export async function startStack(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const resolved = resolveStackConfig(ctx, home, flags, { forUp: true })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '180', { min: 1, max: 3600 })
  const log = flags.json ? () => {} : ctx.err

  const version = await runCompose(ctx, resolved, ['version', '--short'], { cwd: ctx.cwd })
  if (version.code !== 0) throw dockerFailure('`docker compose version`', version)
  await allowWslUp(ctx)
  await keepThisWslUp(ctx)
  await assertDockerPreflights(ctx, resolved)
  const { config, note: renamed } = await nameStack(ctx, resolved)
  if (renamed !== null) log(`[kovo] ${renamed}`)

  // Refuse a server image that is not the pin before anything starts or the stack files name it: a refused image is
  // never started, and the previous server (if any) keeps running on the pin `kovo status` last verified.
  const pulled = await pullStackImages(ctx, config, flags)
  await assertImagePin(ctx, config, flags)
  const files = materializeStack(home, { now: ctx.now })
  for (const backup of files.backups) log(`[kovo] Backed up your edited stack file to ${backup}`)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  writeState(home, { tag: config.tag, port: config.port, bind: config.bind, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage })
  await pullProxyImage(ctx, config, flags)

  const dockerSock = await stackDockerSocket(ctx, config)
  log(`[kovo] Starting stack in ${home} (${config.kovoImage}; docker-proxy socket ${dockerSock.path} via ${dockerSock.source}) ...`)
  const up = await compose(ctx, config, ['up', '-d', '--no-build'])
  if (up.code !== 0) {
    throw await stoppedDistroError(ctx, config, `\`docker compose up -d\` failed (exit ${up.code})`) ?? await composeUpFailure(ctx, up)
  }
  // A stack with a name of its own has nothing of the user's under it.
  const note = renamed ?? up.leftAlone ?? null
  const server = await recordServerPin(ctx, config, flags)
  const warning = nearestImageWarning(config.pin)
  if (warning) log(`[kovo] ${warning}`)

  const summary = {
    dir: home, url: config.origin, tag: config.tag, kovoImage: config.kovoImage, workerImage: config.workerImage, pulled, files, server,
    warnings: [
      ...(note === null ? [] : [{ code: renamed === null ? 'docker_left_alone' : 'docker_name_taken', message: note }]),
      ...(warning === null ? [] : [{ code: 'server_image_nearest', message: warning }]),
    ],
  }
  if (flags.wait === false) return { config, note, summary: { ...summary, healthy: null } }
  log(`[kovo] Waiting for ${config.url}/health (timeout ${timeoutSec}s) ...`)
  const health = await waitForHealth(ctx, { url: config.url, origin: config.origin }, timeoutSec)
  if (health.degraded) {
    const { command } = degradedDockerRemediation(flags.dir)
    throw new CliError(`Kovo started but its Docker engine is unavailable (${describeHealth(health)}).`, {
      hint: `${DEGRADED_DOCKER_HINT} docker-proxy mounts ${dockerSock.path} (resolved from ${dockerSock.source}). Then run: ${command}`,
    })
  }
  if (!health.ok) {
    const failure = `Kovo did not become healthy within ${timeoutSec}s (last: ${describeHealth(health)})`
    throw await stoppedDistroError(ctx, config, failure) ?? new CliError(`${failure}.`, {
      hint: 'Inspect `kovo logs --service kovo` and `kovo doctor`.',
    })
  }
  const sandbox = await assertChromiumSandbox(ctx, config)
  if (sandbox.kind === 'unknown') {
    log(`[kovo] Chromium sandbox: ${sandbox.detail}`)
    summary.warnings.push({ code: 'chromium_sandbox_unchecked', message: `Chromium sandbox ${sandbox.detail}` })
  }
  return { config, note, summary: { ...summary, healthy: true } }
}

/**
 * Start the restore of the labs `kovo down` stopped, each in its background job.
 * @returns {Promise<{ starting: string[], off: { repo: string, reason: string }[] }>} their app folders, and those of labs that stay off
 */
async function bringLabsBack(ctx, home, overrides) {
  const labs = labsComingBack(ctx, home)
  if (labs.starting.length === 0) return labs
  // Loaded here only: the setup jobs are built on this module.
  const { jobDeps, startStoppedLabs } = await import('./setup-jobs.mjs')
  return startStoppedLabs(ctx, home, { ...jobDeps, ...overrides }, null, 'all')
}

/**
 * Before the stack starts: the sandbox of an older Kovo restarts once, so that it shares no folders with this computer.
 * @returns {Promise<{ code: string, message: string }[]>} the warnings of `kovo up`
 */
async function closeFolders(ctx, flags) {
  const config = resolveStackConfig(ctx, resolveHome(ctx, flags.dir), flags, { forUp: true })
  // Loaded here only: it is built on this module.
  const scanUse = async () => (await (await import('./sandbox-use.mjs')).sandboxUse(ctx, config.home)).scans
  const closed = await closeSandboxFolders(ctx, config, scanUse, () => {})
  if (closed.kind === 'nothing_to_do') return []
  if (closed.kind === 'failed') {
    const [{ title, command }] = closed.remediation
    const remediation = [{ code: 'sandbox_not_ready', message: title, command }]
    throw new CliError(closed.reason, { hint: `${title}: \`${command}\``, remediation })
  }
  if (!flags.json) ctx.err(`[kovo] ${closed.notice}`)
  return [{ code: 'sandbox_folders', message: closed.notice }]
}

/** @param {{ setup?: object }} [overrides] setup port overrides for hermetic tests */
export async function cmdUp(ctx, flags, overrides = {}) {
  const started = ctx.now()
  const planned = resolveStackConfig(ctx, resolveHome(ctx, flags.dir), flags, { forUp: true })
  const engineOf = () => (overrides.setup?.labEngine ?? labEngine)(ctx, planned.home, planned)
  // Before anything else of Kovo starts, also when Docker was on.
  await holdAndTell(ctx, engineOf, planned.home)
  const folders = await closeFolders(ctx, flags)
  let config, summary
  try {
    ({ config, summary } = await startStack(ctx, flags))
    summary.warnings.unshift(...folders)
  } catch (error) {
    if (!(flags.json && error instanceof ServerMismatchError)) throw error
    const envelope = serverMismatchEnvelope('up', error, Math.max(0, Math.floor(ctx.now() - started)))
    return emitWithNews(ctx, envelope)
  }
  let pairing = null
  if (summary.healthy) {
    try {
      pairing = (await loginLocal(ctx, config)).pairing
    } catch (error) {
      if (isQuestion(error)) throw error
      if (!flags.json) ctx.err(`[kovo] Could not mint a pairing link: ${error.message}`)
    }
  }
  const { starting: labs, off } = await bringLabsBack(ctx, summary.dir, overrides.setup)
  summary.warnings.push(...off.map(({ reason }) => ({ code: 'lab_led_elsewhere', message: reason })))
  summary.warnings.push(...(await labsOffWarnings(ctx, engineOf, summary.dir, off.map(({ repo }) => repo))), ...takeLabNews(ctx))
  const result = { ...summary, pairingUrl: pairing?.url ?? null, pairingExpiresAt: pairing?.expiresAt ?? null, labs }
  if (flags.json) return emitWithNews(ctx, upEnvelope(result, Math.max(0, Math.floor(ctx.now() - started))))
  emitUp(ctx, result)
  return 0
}

/** The `kovo.agent/v1` success envelope of `kovo up --json`: the stack summary is `data`. */
function upEnvelope(summary, durationMs) {
  const state = summary.healthy === null ? 'starting' : 'running'
  const signIn = summary.pairingUrl ? ` Sign in once with ${summary.pairingUrl} (one-time link; kovo login mints a new one).` : ''
  const labs = summary.labs.map(lab => ` The lab of ${lab} is starting again in the background.`).join('')
  return {
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: 'up',
    status: 'ok',
    exitCode: agentExitCode('up', 'ok'),
    data: { message: `Kovo ${summary.tag} is ${state} at ${summary.url}.${signIn}${labs}`, ...summary },
    warnings: summary.warnings,
    remediation: [],
    telemetry: { durationMs, runId: null },
  }
}

function emitUp(ctx, summary) {
  ctx.out('')
  ctx.out(`  Kovo ${summary.tag} is ${summary.healthy === null ? 'starting' : 'running'}`)
  ctx.out(`  URL        : ${summary.url}`)
  if (summary.pairingUrl) {
    ctx.out(`  Sign in    : ${summary.pairingUrl}`)
    ctx.out('               (one-time link, expires in 5 minutes — run `kovo login` for a new one)')
  } else if (summary.healthy === null) {
    ctx.out('  Sign in    : run `kovo login` once the stack is healthy')
  }
  for (const lab of summary.labs) ctx.out(`  Lab        : ${lab} (starting again in the background)`)
  for (const { code, message } of summary.warnings) if (code.startsWith('lab_')) ctx.out(`  Lab        : ${message}`)
  ctx.out(`  Stack dir  : ${summary.dir}`)
  ctx.out('')
}

/**
 * The containers outside the stack that use Kovo's data volume, such as a lab's. While one is there,
 * `docker compose down --volumes` keeps the volume and still exits 0.
 * @returns {Promise<string[]>} their names; none when Docker does not answer, which `down` itself then reports
 */
async function dataVolumeHolders(ctx, config) {
  const format = `{{.Label "${PROJECT_LABEL}"}}|{{.Names}}`
  const filter = `volume=${dataVolumeName(config.project)}`
  const res = await runStackDocker(ctx, config, ['container', 'ls', '-a', '--filter', filter, '--format', format])
  if (res.code !== 0) return []
  const rows = String(res.stdout ?? '').split('\n').filter(Boolean).map(line => line.split('|'))
  return rows.filter(([project]) => project !== config.project).map(([, name]) => name)
}

/** `kovo down` did nothing: the containers under this stack's names are another Kovo's, and this one has none. */
export class OtherKovoError extends CliError {
  /** @param {string} other the other Kovo's folder */
  constructor(other) {
    super(`Kovo stopped and deleted nothing: the Kovo in this Docker is another one, from ${other}.`, {
      hint: 'To stop that one, run `kovo down` of that Kovo.',
    })
    this.other = other
  }
}

/** Refuse a `down` that could only reach another Kovo's things. In Kovo's own sandbox there is no other. */
async function refuseOtherKovo(ctx, config) {
  if (isOwnEngine(await stackRuntime(ctx, config))) return
  const state = await readEngine(args => runStackDocker(ctx, config, args))
  // Known limit: once the other Kovo has run `kovo down`, no container names it, so the volume it kept looks like this one's.
  const other = onlyOtherKovo(state, { home: await engineHome(ctx, config), project: config.project })
  if (other !== null) throw new OtherKovoError(other)
}

/**
 * `kovo down`: the stack, then the labs, then the machine of Kovo's own Docker.
 * @param {Emit | null} [emit] with `--json`: everything said on the way goes into the one envelope @returns {Promise<number>}
 */
export async function cmdDown(ctx, flags, emit = null) {
  /** @type {string[]} */
  const said = []
  const teller = emit === null ? ctx : { ...ctx, err: line => said.push(line.replace(/^\[kovo\] /, '')) }
  const home = resolveHome(ctx, flags.dir)
  if (flags.volumes !== true && (await offSinceDown(ctx, home))) {
    requireStack(resolveStackConfig(ctx, home, flags))
    teller.err(`[kovo] ${offText(ctx)} There is nothing to stop.`)
    return emit === null ? 0 : emit('ok', said.join(' '), { volumesRemoved: false })
  }
  /** @type {string[]} */
  let running = []
  /** @type {import('./sandbox-stop.mjs').MachineStop} */
  let machine = { kind: 'no_machine' }
  try {
    await downStack(teller, flags, async config => {
      running = await stopLabsToo(teller, config)
      if (running.length > 0) return
      machine = await stopOwnMachine(teller, config)
      const text = machineStopText(machine, ctx)
      if (text !== null) teller.err(`[kovo] ${text}`)
    })
  } catch (error) {
    // Only a `--json` call has something unsaid here. The envelope of a thrown error is cut at a length, so it is written whole.
    if (emit === null || said.length === 0) throw error
    const words = [redactText(error?.message ?? error, { max: Number.POSITIVE_INFINITY }), ...said].join(' ')
    if (isQuestion(error)) return emit('needs_human', words, {}, errorFixes(error))
    const fixes = error?.hint ? [{ text: redactText(error.hint), command: null }] : []
    return emit('error', `${redactText(error?.message ?? error)} ${said.join(' ')}`, {}, fixes)
  }
  const data = { volumesRemoved: flags.volumes === true }
  if (machine.kind === 'failed') {
    const hint = 'Run `kovo down` again.'
    if (emit === null) throw new CliError(`Kovo could not stop ${machine.machine}.`, { hint })
    return emit('error', said.join(' '), data, [{ text: hint, command: null }])
  }
  if (running.length === 0) return emit === null ? 0 : emit('ok', said.join(' '), data)
  const failure = `The stack was stopped, but Kovo could not stop ${running.join('; ')}.`
  const hint = 'Run `kovo down` again. To remove the lab of an app with its data instead: `kovo lab down --repo <app folder>`.'
  if (emit === null) throw new CliError(failure, { hint })
  return emit('error', `${failure} ${said.join(' ')}`, data, [{ text: hint, command: null }])
}

/**
 * Stop the labs, which use most of the memory, and say so. @returns {Promise<string[]>} those that still run, and why
 */
async function stopLabsToo(ctx, config) {
  const stopped = await stopRunningLabs(ctx, labEngine(ctx, config.home, config), config.home, isOwnEngine(await stackRuntime(ctx, config)))
  if (stopped.kind === 'failed') return [`the labs, because Docker did not list them (${redactText(stopped.reason)})`]
  const failures = []
  for (const { name, stop, returns } of stopped.labs) {
    if (stop.kind === 'failed') {
      failures.push(`the lab of ${name} (${redactText(stop.reason)})`)
      // Said here too: a problem with the volumes ends the command with that instead.
      ctx.err(`[kovo] The lab of ${name} still runs: ${redactText(stop.reason)}`)
      continue
    }
    const next = returns
      ? 'The next `kovo up` or `kovo setup --json` starts it again.'
      : 'To start it again, run `kovo lab boot --json` for its app.'
    ctx.err(`[kovo] Stopped the lab of ${name}. Its containers and data were kept. ${next}`)
  }
  return failures
}

/**
 * Stop this Kovo's stack.
 * @param {(config: ReturnType<typeof resolveStackConfig>) => Promise<void>} afterStop runs once the stack is stopped, before
 *   anything about the volumes is reported
 */
export async function downStack(ctx, flags, afterStop) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  await refuseOtherKovo(ctx, config)
  const args = ['down']
  if (flags.volumes === true) args.push('--volumes')
  const holders = flags.volumes === true ? await dataVolumeHolders(ctx, config) : []
  const res = await compose(ctx, config, args, { stdio: flags.json ? 'pipe' : 'inherit' })
  if (res.code !== 0) throw dockerFailure('`docker compose down`', res)
  await afterStop(config)
  await letThisWslStop(ctx)
  if (res.leftAlone) ctx.err(`[kovo] ${res.leftAlone}`)
  if (holders.length > 0) {
    throw new CliError(
      `The stack was stopped, but Kovo's data is still in the volume ${dataVolumeName(config.project)}: ${holders.join(', ')} uses it.`,
      { hint: 'Remove your labs with `kovo lab down`, then run `kovo down --volumes` again.' },
    )
  }
  if (res.dataLeft) {
    const volume = dataVolumeName(config.project)
    throw new CliError(`This Kovo's containers are gone, but the volume ${volume} is still there: Kovo cannot tell that it is only its own.`, {
      hint: `See what uses it with \`docker ps -a --filter volume=${volume}\`.`,
    })
  }
  ctx.err(flags.volumes === true
    ? '[kovo] Stack stopped and volumes removed (all scan data deleted).'
    : '[kovo] Stack stopped. Data volumes kept (pass --volumes to delete them).')
}

/** Parse `docker compose ps --format json` (JSON array or JSON-lines, depending on compose version). */
export function parseComposePs(text) {
  const trimmed = String(text ?? '').trim()
  if (!trimmed) return []
  let rows
  if (trimmed.startsWith('[')) {
    rows = JSON.parse(trimmed)
  } else {
    rows = trimmed.split('\n').filter(Boolean).map(line => JSON.parse(line))
  }
  return rows.map(r => ({
    service: r.Service, name: r.Name, state: r.State, health: r.Health ?? '', status: r.Status ?? '', id: r.ID ?? '',
    exitCode: Number.isInteger(r.ExitCode) ? r.ExitCode : null,
  }))
}

/** `kovo status --url <url>`: the stack and its health. @param {Emit | null} [emit] */
export async function cmdStatus(ctx, flags, emit = null) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  let services = []
  let composeError = null
  const off = await offSinceDown(ctx, home)
  if (off) {
    composeError = offText(ctx)
  } else if (existsSync(stackPaths(home).compose)) {
    const ps = await compose(ctx, config, ['ps', '--all', '--format', 'json'])
    if (ps.code === 0) {
      try {
        services = parseComposePs(ps.stdout)
      } catch {
        composeError = 'unparseable `docker compose ps` output'
      }
    } else {
      composeError = String(ps.stderr || '').trim().split('\n').at(-1) || `exit ${ps.code}`
    }
  } else {
    composeError = `no stack in ${home} (run \`kovo up\`)`
  }
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }
  const health = await checkHealth(ctx, conn)
  const result = { dir: home, project: config.project, url: conn.origin, tag: config.tag, services, composeError, health }
  if (emit !== null) {
    const why = off ? { text: 'Start Kovo again', command: 'kovo up --json' } : { text: 'Find out why', command: 'kovo doctor --json' }
    const message = `Health of ${conn.origin}: ${describeHealth(health)}.${off && !health.ok ? ` ${offText(ctx)}` : ''}`
    return emit(health.ok ? 'ok' : 'error', message, result, health.ok ? [] : [why])
  }
  ctx.out(`Stack dir : ${home}`)
  ctx.out(`Project   : ${config.project}`)
  ctx.out(`Images    : ${config.kovoImage}, ${config.workerImage}`)
  if (composeError) ctx.out(`Compose   : ${composeError}`)
  for (const s of services) ctx.out(`  ${s.service.padEnd(13)} ${s.state}${s.health ? ` (${s.health})` : ''}  ${s.status}`)
  ctx.out(`Health    : ${conn.origin}/health -> ${describeHealth(health)}`)
  await maybePrintUpdateHint(ctx, flags, config.tag)
  return health.ok ? 0 : 1
}

/**
 * What `compose logs` is asked for; nothing means every service. The log of the lab copy gate can quote a lab's database, so it is
 * only shown when it is asked for by name.
 * @param {string | undefined} service the one the user named @param {boolean} hasGate @returns {Promise<string[]>}
 */
async function loggedServices(ctx, config, service, hasGate) {
  if (service !== undefined) return [service]
  if (!hasGate) return []
  const res = await compose(ctx, config, ['config', '--services'])
  if (res.code !== 0) throw dockerFailure('`docker compose config`', res)
  return res.stdout.split(/\s+/).filter(name => name !== '' && name !== COPY_GATE_SERVICE)
}

/** `kovo logs`: Kovo's own containers. @param {Emit | null} [emit] with `--json`: the newest lines, secrets left out */
export async function cmdLogs(ctx, flags, emit = null) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  requireStack(config)
  const hasGate = hasCopyGate(home)
  const known = hasGate ? [...SERVICES, COPY_GATE_SERVICE] : SERVICES
  if (flags.service !== undefined && !known.includes(flags.service)) {
    throw new CliError(`--service must be one of: ${known.join(', ')}.`)
  }
  const tail = parseIntOption('tail', flags.tail, { min: 0, max: 1_000_000 })
  const args = ['logs']
  if (await offSinceDown(ctx, home)) {
    const message = `${offText(ctx)} There are no logs until \`kovo up\` starts it again.`
    if (emit !== null) return emit('ok', message, { lines: [] })
    ctx.err(`[kovo] ${message}`)
    return 0
  }
  if (emit !== null) {
    if (flags.follow) throw new CliError('--follow never ends, so it cannot answer with --json.', { exitCode: 8, hint: 'kovo logs --json' })
    const shown = tail ?? LAB_BOOT_LOG_TAIL_LINES
    // Compose prints that many lines of each container, one container after another or mixed.
    const services = await loggedServices(ctx, config, flags.service, hasGate)
    const res = await compose(ctx, config, ['logs', '--no-color', '--tail', String(shown), ...services], {
      newestLines: shown * (services.length || SERVICES.length),
    })
    if (res.code !== 0) throw dockerFailure('`docker compose logs`', res)
    // As one text: a private key spans lines.
    const lines = redactText(output(res), { max: Number.POSITIVE_INFINITY }).split(/\r?\n/).filter(line => line.trim() !== '')
    const without = hasGate && !flags.service
      ? ` Without those of ${COPY_GATE_SERVICE}, which can quote a lab's database: \`${kovoCommand(['logs', '--service', COPY_GATE_SERVICE], ctx)}\`.`
      : ''
    const message = `The newest log lines of ${flags.service ?? "Kovo's containers"}, at most ${shown} each (\`--tail <n>\` for more).${without}`
    return emit('ok', message, { lines })
  }
  if (flags.follow) args.push('--follow')
  if (tail !== undefined) args.push('--tail', String(tail))
  args.push(...(await loggedServices(ctx, config, flags.service, hasGate)))
  const res = await compose(ctx, config, args, { stdio: 'inherit' })
  return res.code === 0 ? 0 : 1
}

export async function cmdLogin(ctx, flags) {
  if (!flags.json) return loginStack(ctx, flags)
  // `--json`: one `kovo.agent/v1` envelope whose `message` carries the link, like every agent-facing command.
  const started = ctx.now()
  const envelope = (status, data, remediation) => ({
    schemaVersion: AGENT_SCHEMA_VERSION, command: 'login', status, exitCode: agentExitCode('login', status), data,
    warnings: [], remediation, telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  })
  let summary
  try {
    summary = await loginStack(ctx, flags)
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    if (error.status === 'needs_human') {
      const message = redactText(error.message, { max: Number.POSITIVE_INFINITY })
      return emitWithNews(ctx, envelope('needs_human', { message }, error.remediation))
    }
    const status = error.exitCode === 8 ? 'usage' : error.exitCode === 4 ? 'env_missing' : 'error'
    const fixes = error.hint ? [{ code: 'next_step', message: redactText(error.hint), command: null }] : []
    return emitWithNews(ctx, envelope(status, { message: redactText(error.message) }, fixes))
  }
  const remote = isRemoteSession(ctx.env)
  const forward = remote
    ? ' If you have not yet, first on YOUR OWN COMPUTER, in a new terminal, run ' +
      `\`${remoteDashboardSteps(ctx.env, summary.url).command}\` (or use your usual SSH host) and keep it running; ` +
      'editors with remote support (VS Code Remote-SSH, Cursor, JetBrains Gateway) forward it automatically.'
    : ''
  const message = `Open this one-time sign-in link (it expires in a few minutes): ${summary.pairingUrl}${forward}`
  return emitWithNews(ctx, envelope('ok', { ...summary, remote, message }, []))
}

/** `kovo login`: mint a one-time sign-in link; with `--json` the caller wraps the returned summary in an envelope. */
async function loginStack(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const explicitToken = flags.token ?? ctx.env.KOVO_TOKEN
  // Reading the session or the first sign-in from the container would start the machine, only to find no container.
  if (!flags.url && (await offSinceDown(ctx, home))) throw new CliError(offText(ctx), { hint: 'kovo up' })
  if (explicitToken !== undefined && !TOKEN_RE.test(String(explicitToken).trim())) {
    throw new CliError('The session token is malformed (expected 64 lowercase hex characters).')
  }
  let target = config
  if (flags.url) {
    const origin = normalizeServerUrl(flags.url)
    target = { ...config, url: origin, origin }
  }
  if (flags.url && !explicitToken && !existsSync(stackPaths(home).compose)) {
    throw new CliError(`Cannot read a session for ${target.url} without a local stack.`, { hint: 'Pass --token or set KOVO_TOKEN.' })
  }
  const { pairing, sessionFile } = await loginLocal(ctx, target, {
    save: flags.save !== false,
    token: explicitToken?.trim(),
    bootstrapFallback: !flags.url,
  })
  if (flags.json) return { url: target.origin, pairingUrl: pairing.url, expiresAt: pairing.expiresAt ?? null, sessionFile }
  ctx.out(`Open this one-time sign-in link${pairing.ttlSeconds ? ` (expires in ${Math.round(pairing.ttlSeconds / 60)} min)` : ''}:`)
  ctx.out(`  ${pairing.url}`)
  if (sessionFile) ctx.err(`[kovo] CLI session saved to ${sessionFile} (mode 0600).`)
  return 0
}

export {
  RELEASES_LATEST_API, compareReleaseTags, fetchLatestReleaseTag, maybePrintUpdateHint,
} from './stack-release.mjs'
export { cmdUpgrade, detectActiveScans, listActiveScans } from './stack-upgrade.mjs'
