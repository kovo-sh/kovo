// `kovo doctor`: structured PASS/WARN/FAIL diagnostics for the local Kovo stack; independent probes run in
// parallel and every check carries informational `durationMs` plus a remediation `hint` when not PASS.
import { existsSync } from 'node:fs'
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import {
  buildxCheck, copyGateChecks, engineProcessChecks, halfLabChecks, localLabCheck, nodeCheck, parseJson, reusedNote, serverImageCheck,
  stackFilesCheck, standingLabChecks, TITLES, wslKeeperChecks,
} from './doctor-checks.mjs'
import { dockerApiHint, dockerDownCheck, behindDocker, hostNeeds, profileBehindDocker, refusalOf } from './doctor-engine-down.mjs'
import { doctorRuntimeProfile, selinuxHoldsProxy } from './doctor-engine-profile.mjs'
import { describeStackSocket, evaluateComposeIsolation, evaluateRuntimeIsolation } from './doctor-isolation.mjs'
import {
  check, containerLimitsChecks, engineHost, FAIL, firstLine, foldersCheck, isProbeFailure, PASS, scanWorkerCheck, WARN,
} from './doctor-scan-checks.mjs'
import { labEngine } from './lab-engine.mjs'
import { emitWithNews } from './lab-news.mjs'
import { refuseThroughLink } from './lab-without-record.mjs'
import { keptData, keptDataChecks } from './kept-data.mjs'
import { askWhere } from './kovo-elsewhere.mjs'
import { DEGRADED_DOCKER_HINT, checkHealth, degradedDockerRemediation, describeHealth, resolveHome } from './rpc.mjs'
import { offSinceDown } from './runtime/index.mjs'
import { ENGINE_VERSION_ARGS, engineAnswer } from './runtime/docker-answer.mjs'
import { checkCompose, updateDockerTool } from './runtime/docker-tools.mjs'
import { keeperState } from './runtime/wsl-guest.mjs'
import { offText } from './sandbox-stop.mjs'
import { jobDeps } from './setup-jobs.mjs'
import { setupStatePath } from './setup-state.mjs'
import {
  checkChromiumSandbox, checkDockerApiVersion, compose, localLabConsent, maybePrintUpdateHint, resolveStackConfig, runCompose,
  runStackDocker, stackPaths, stackRuntime,
} from './stack.mjs'
import { printedCommand } from './user-command.mjs'
import { CliError, isQuestion, table } from './util.mjs'
import { compareVersions } from './version.mjs'

export { evaluateComposeIsolation, evaluateRuntimeIsolation, localLabCheck }

/** Those of `TITLES` that Kovo needs whether or not its server runs. */
const ALWAYS_REQUIRED = new Set(['docker', 'docker-api', 'compose', 'buildx', 'container-limits'])

async function containerId(ctx, config, service) {
  const res = await compose(ctx, config, ['ps', '-q', service])
  return res.code === 0 ? firstLine(res.stdout) : ''
}

async function inspectContainer(probes, id) {
  if (!id) return null
  const res = await probes.docker(['inspect', id])
  const parsed = res.code === 0 ? parseJson(res.stdout) : undefined
  return Array.isArray(parsed) ? parsed[0] ?? null : null
}

/**
 * Times one check: `durationMs` is informational telemetry (never a pass/fail threshold). Each check is an
 * independent promise so `runDoctor` overlaps every Docker / HTTP probe while keeping the report order fixed.
 */
async function timed(ctx, build) {
  const started = ctx.now()
  const result = await build()
  return { ...result, durationMs: Math.max(0, ctx.now() - started) }
}

/**
 * `kovo doctor --json` as the standard `kovo.agent/v1` envelope: the report is `data`, each failed required check's
 * hint a remediation (with its exact command when the check has one).
 * @param {{ now: () => number }} ctx @param {number} started
 * @param {{ ok: boolean, dir: string, checks: any[], runtimeProfile: unknown }} report
 * @param {string} allPassed what it says when no required check failed
 */
function doctorEnvelope(ctx, started, report, allPassed) {
  const failed = report.checks.filter(c => c.required && c.status === FAIL)
  const status = report.ok ? 'ok' : 'error'
  const message = report.ok
    ? allPassed
    : `kovo doctor: required checks failed: ${failed.map(c => c.id).join(', ')}.`
  return {
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: 'doctor',
    status,
    exitCode: agentExitCode('doctor', status),
    data: { ...report, message },
    warnings: [],
    remediation: failed.map(c => ({
      code: 'next_step',
      message: `${c.title}: ${c.hint ?? c.detail}`,
      command: c.remediation?.[0]?.command ?? null,
    })),
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  }
}

/**
 * Docker probes over the same runtime `kovo up` / `kovo setup` use (system Docker, Kovo's rootless engine under
 * ~/.kovo/runtime, Colima or the kovo WSL distro). A runtime that cannot be resolved becomes a failed probe carrying
 * the runtime's own reason, never a spawn ENOENT for a `docker` that is not on PATH. A question for the user that one of them meets is no
 * failure: `askUser` throws it.
 */
function runtimeProbes(ctx, config) {
  /** @type {CliError | null} */
  let question = null
  const viaRuntime = async run => {
    try {
      return await run()
    } catch (error) {
      if (!(error instanceof CliError)) throw error
      if (isQuestion(error)) question ??= error
      return { code: 1, stdout: '', refused: refusalOf(error), stderr: error.hint ? `${error.message} ${error.hint}` : error.message }
    }
  }
  const docker = (args, options = {}) => viaRuntime(() => runStackDocker(ctx, config, args, options))
  return {
    docker,
    findEngine: () => viaRuntime(() => stackRuntime(ctx, config)),
    askUser: () => {
      if (question !== null) throw question
    },
    composeVersion: () => viaRuntime(() => runCompose(ctx, config, ['version', '--short'], { cwd: ctx.cwd })),
    /** Context for docker-socket.mjs helpers that shell out to `docker`. */
    dockerCtx: { ...ctx, runner: (command, args, options) => (command === 'docker' ? docker(args, options) : ctx.runner(command, args, options)) },
  }
}

const ALL_PASSED = 'kovo doctor: all required checks passed.'

/**
 * The report while Kovo's machine is off since `kovo down`: only what can be checked without starting it, which would take the
 * memory again that the user wanted back. Every other check is a WARN that says so, never a PASS.
 * @param {object} ctx @param {{ json?: boolean, dir?: string }} flags
 */
async function doctorWhileOff(ctx, flags) {
  const started = ctx.now()
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags)
  const on = 'The next `kovo setup` or `kovo up` starts both.'
  const where = askWhere(ctx, home)
  const rows = await Promise.all([
    timed(ctx, async () => nodeCheck(ctx)),
    timed(ctx, async () => stackFilesCheck(home, stackPaths(home))),
    timed(ctx, async () => localLabCheck(home)),
  ])
  const unchecked = Object.entries(TITLES).map(([id, title]) =>
    ({ ...check(id, title, ALWAYS_REQUIRED.has(id), WARN, 'not checked: Kovo is off'), durationMs: 0 }))
  const more = keptDataChecks(await keptData(ctx))
  const checks = [...rows, ...unchecked, ...more.map(row => ({ ...row, durationMs: 0 }))]
  const allPassed = `kovo doctor: ${offText(ctx)} That is no fault. ${on} What needs Kovo on was not checked.`
  const allowLocalLab = ctx.env.KOVO_ALLOW_LOCAL_LAB === '1' || localLabConsent(home).kind === 'enabled'
  const runtimeProfile = { status: 'unavailable', allowLocalLab, detail: offText(ctx), hint: on }
  return reportDoctor(ctx, flags, { started, home, checks, where, runtimeProfile, tag: config.tag, allPassed })
}

export async function runDoctor(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  if (!flags.url && (await offSinceDown(ctx, home))) return doctorWhileOff(ctx, flags)
  const started = ctx.now()
  const config = resolveStackConfig(ctx, home, flags)
  // The checks below start Kovo's Docker, and each would take the question for its own failure.
  await refuseThroughLink(ctx, home)
  const paths = stackPaths(home)
  const haveCompose = existsSync(paths.compose)
  const probes = runtimeProbes(ctx, config)
  const inUse = ctx.platform === 'linux' && (haveCompose || existsSync(setupStatePath(home)))
  // Before the probes: finding the engine starts a missing keeper again.
  const keeper = inUse
    ? await keeperState({ ...engineHost(ctx), sleep: ctx.sleep })
    : { kind: /** @type {const} */ ('not_wsl') }

  const where = askWhere(ctx, home)
  // Alone: what Kovo has to ask the user before it starts the engine again, no probe has to find out too.
  await probes.findEngine()
  probes.askUser()
  // Independent probes start immediately; dependent checks chain on exactly the facts they need.
  const dockerInfo = probes.docker([...ENGINE_VERSION_ARGS])
  const dockerOkP = dockerInfo.then(info => engineAnswer(info).kind === 'answers')
  const hostNeedsP = dockerInfo.then(async info => ((await dockerOkP) ? { kind: 'nothing' } : hostNeeds(ctx, home, info)))
  const composeVersion = probes.composeVersion()
  const composeOkP = composeVersion.then(cv => cv.code === 0 && compareVersions(firstLine(cv.stdout).replace(/^v/, ''), '2.0.0') >= 0)
  const canComposeP = Promise.all([dockerOkP, composeOkP]).then(([d, c]) => d && c && haveCompose)
  const idsP = canComposeP.then(async can => {
    if (!can) return { kovoId: '', proxyId: '' }
    const [kovoId, proxyId] = await Promise.all([containerId(ctx, config, 'kovo'), containerId(ctx, config, 'docker-proxy')])
    return { kovoId, proxyId }
  })
  const proxyInspectedP = idsP.then(({ proxyId }) => inspectContainer(probes, proxyId))
  const kovoInspectedP = idsP.then(({ kovoId }) => inspectContainer(probes, kovoId))
  const conn = flags.url ? { url: flags.url, origin: flags.url } : { url: config.url, origin: config.origin }

  const healthP = checkHealth(ctx, conn)
  const runtimeProfileP = timed(ctx, () => doctorRuntimeProfile(ctx, config, probes))
  // Read after the checks: until then a question in it is no unhandled error.
  runtimeProfileP.catch(() => {})
  const checks = await Promise.all([
    // 1. Node.js runtime
    timed(ctx, async () => nodeCheck(ctx)),

    // 2. Docker CLI + daemon
    timed(ctx, async () => {
      const info = await dockerInfo
      if (!(await dockerOkP)) return dockerDownCheck(info, await hostNeedsP)
      const note = await reusedNote(ctx, home, inUse, probes)
      return check('docker', TITLES.docker, true, PASS, `server ${firstLine(info.stdout)}${note}`)
    }),

    // 2b. Docker Engine 26+ (API >= 1.45) for worker volume-subpath scratch mounts
    timed(ctx, async () => {
      const api = (await dockerOkP) ? await checkDockerApiVersion(ctx, config) : null
      return api
        ? check('docker-api', TITLES['docker-api'], true, api.ok ? PASS : FAIL, api.detail, api.hint)
        : check('docker-api', TITLES['docker-api'], false, WARN, 'skipped (Docker daemon unavailable)',
          dockerApiHint(await hostNeedsP))
    }),

    // 2c. Chromium sandbox where Kovo runs it: a sandboxed launch in the kovo container (`sandbox-userns.mjs`); a probe
    // that cannot run is a WARN, never a PASS. On native Linux the host AppArmor userns sysctl explains (and fails) it.
    // A probe that throws (CliError, spawn failure) is one required FAIL row; the other checks still report.
    timed(ctx, async () => {
      const title = TITLES['apparmor-userns']
      let sandbox
      try {
        sandbox = await checkChromiumSandbox(ctx, config)
      } catch (error) {
        if (!isProbeFailure(error)) throw error
        return check('apparmor-userns', title, true, FAIL, `sandbox probe failed: ${error.message}`,
          error.hint ?? 'Run `kovo up`, then re-run `kovo doctor`.')
      }
      const status = { pass: PASS, fail: FAIL, unknown: WARN }[sandbox.kind]
      return check('apparmor-userns', title, sandbox.kind !== 'unknown', status, sandbox.detail, sandbox.hint)
    }),

    // 3. docker compose v2
    timed(ctx, async () => {
      const cv = await composeVersion
      const version = firstLine(cv.stdout).replace(/^v/, '')
      const fit = (await composeOkP) ? checkCompose(version) : null
      if (fit?.kind === 'too_old') return check('compose', TITLES.compose, true, FAIL, fit.reason, updateDockerTool('Compose', ctx.platform))
      const row = check('compose', TITLES.compose, true, (await composeOkP) ? PASS : FAIL,
        cv.code === 0 ? `v${version}` : firstLine(cv.stderr) || 'docker compose unavailable',
        'Install the Docker Compose v2 plugin (https://docs.docker.com/compose/install/).')
      return behindDocker(row, await hostNeedsP)
    }),

    // 3b. docker buildx through the same client lab boot drives (`lab-build.mjs` builds lab images only with buildx)
    timed(ctx, async () => {
      const [buildx, cv] = await Promise.all([probes.docker(['buildx', 'version']), composeVersion])
      return behindDocker(buildxCheck(buildx, ctx.platform, String(cv.stdout ?? '')), await hostNeedsP)
    }),

    // 4. Materialized stack files (compose + seccomp)
    timed(ctx, async () => stackFilesCheck(home, paths)),

    // 5. Kovo /health (required once the stack runs or an explicit --url is given)
    timed(ctx, async () => {
      const [health, { kovoId }] = await Promise.all([healthP, idsP])
      const running = Boolean(kovoId)
      // A server that answers `degraded` is up but cannot reach Docker: always a required failure.
      const required = running || Boolean(flags.url) || health.degraded
      let hint = running ? 'Check `kovo logs --service kovo`; the server may still be starting.' : 'Start the stack with `kovo up`.'
      if (!health.degraded) {
        return check('health', TITLES.health, required, health.ok ? PASS : required ? FAIL : WARN,
          `${conn.origin}/health -> ${describeHealth(health)}`, hint)
      }
      const remediation = degradedDockerRemediation(flags.dir)
      const proxyInspected = await proxyInspectedP
      hint = selinuxHoldsProxy(await runtimeProfileP, proxyInspected)
        ? "SELinux is on in this Docker and refuses its socket to Kovo's docker-proxy, which was made without `label=disable`. "
          + `This makes it again with that option: ${remediation.command}`
        : `${DEGRADED_DOCKER_HINT} ${await describeStackSocket(ctx, config, proxyInspected)} Then run: ${remediation.command}`
      const row = check('health', TITLES.health, true, FAIL, `${conn.origin}/health -> ${describeHealth(health)}`, hint)
      return { ...row, remediation: [remediation] }
    }),

    // 6. Isolation: compose model + running containers
    timed(ctx, async () => {
      const title = TITLES.isolation
      if (!(await canComposeP)) {
        return check('isolation', title, false, WARN, 'skipped (no stack or Docker unavailable)',
          'Run `kovo up`, then re-run `kovo doctor`.')
      }
      const { kovoId, proxyId } = await idsP
      const [cfg, kovoInspected, proxyInspected] = await Promise.all([
        compose(ctx, config, ['config', '--format', 'json']),
        kovoInspectedP,
        proxyInspectedP,
      ])
      const problems = []
      const model = cfg.code === 0 ? parseJson(cfg.stdout) : undefined
      if (model) problems.push(...evaluateComposeIsolation(model))
      else problems.push('`docker compose config` failed')
      let isolationDetail = 'compose model (stack not running)'
      if (kovoId || proxyId) {
        problems.push(...evaluateRuntimeIsolation({ id: kovoId, inspected: kovoInspected }, { id: proxyId, inspected: proxyInspected }))
        isolationDetail = 'compose model + running containers'
      }
      return check('isolation', title, true, problems.length ? FAIL : PASS,
        problems.length ? problems.join('; ') : `ok (${isolationDetail})`,
        'Restore the bundled topology with `kovo up` and never mount /var/run/docker.sock into kovo.')
    }),

    // 7. Pinned worker image present locally
    timed(ctx, async () => {
      const worker = (await dockerOkP)
        ? await probes.docker(['image', 'inspect', '--format', '{{.Id}}', config.workerImage])
        : { code: 1 }
      return check('worker-image', TITLES['worker-image'], false, worker.code === 0 ? PASS : WARN,
        `${config.workerImage}${worker.code === 0 ? ' present' : ' not pulled yet'}`,
        `Run \`kovo up --pull\` (or \`${printedCommand('docker', ['pull', config.workerImage])}\`).`)
    }),

    // 8. Local-lab consent (informational: the server refuses lab origins until the user chooses an app in a lab)
    timed(ctx, async () => localLabCheck(home)),

    // 9. The running server is the image this CLI pins (the CLI and its server move together)
    timed(ctx, async () => serverImageCheck(config, await idsP, await kovoInspectedP, flags.dir)),

    // 10. One real scan worker, with the limits a scan gives it
    timed(ctx, async () => scanWorkerCheck(ctx, home, flags, config.pin, await healthP)),
  ])

  // After the Docker probes: resolving the runtime may just have started the engine.
  const look = { engineOf: () => ({ ...labEngine(ctx, home, config), docker: probes.docker }), labLive: jobDeps.labLive }
  const engineRows = await timed(ctx, async () => ({
    rows: [...(await engineProcessChecks(ctx, probes)), ...(await containerLimitsChecks(ctx, probes)),
      ...(await wslKeeperChecks(ctx, keeper, await dockerOkP)), ...(await copyGateChecks(home, config, probes)),
      ...((await dockerOkP) ? await halfLabChecks(ctx, home, look) : []),
      ...((await dockerOkP) ? await standingLabChecks(ctx, home, probes.docker, config.project) : []), ...(await foldersCheck(ctx, config)),
      ...keptDataChecks(await keptData(ctx))],
  }))
  checks.push(...engineRows.rows.map(row => ({ ...row, durationMs: engineRows.durationMs })))
  const runtimeProfile = profileBehindDocker(await runtimeProfileP, await hostNeedsP)
  probes.askUser()
  return reportDoctor(ctx, flags, { started, home, checks, where, runtimeProfile, tag: config.tag, allPassed: ALL_PASSED })
}

/** The rows as a table. @param {any[]} checks */
const rowsText = checks => table(checks.map(c => [c.status, c.title, c.detail]), ['STATUS', 'CHECK', 'DETAIL'])

/** What to do about the rows that did not pass. @param {any[]} checks @returns {string[]} */
const hintLines = checks =>
  checks.filter(c => c.status !== PASS && c.hint).flatMap(c =>
    [`${c.status === FAIL ? 'fix' : 'tip'}: ${c.hint}`, ...(c.remediation ?? []).map(r => `  run: ${r.command}`)])

/**
 * The row about the other Docker on this computer comes last. Kovo sets that Docker no time to answer, so while it does not, the
 * others are shown, and what doctor waits for. That row is never a required one, so what they say of Kovo holds.
 * @param {object} ctx @param {{ json?: boolean }} flags
 * @param {{ started: number, home: string, checks: any[], where: ReturnType<typeof askWhere>, runtimeProfile: any, tag: string,
 *   allPassed: string }} report
 */
async function reportDoctor(ctx, flags, { started, home, checks: others, where, runtimeProfile, tag, allPassed }) {
  const known = await where.byNow()
  const shown = [...others, ...(known ?? [])]
  const ok = shown.every(c => !c.required || c.status !== FAIL)
  if (flags.json) {
    // The one envelope has every row, so what is known by now goes to stderr.
    if (known === null) ctx.err(`${rowsText(shown)}\n[kovo] ${where.waitText()}`)
    const checks = [...others, ...(await where.rows)]
    emitWithNews(ctx, doctorEnvelope(ctx, started, { ok, dir: home, checks, runtimeProfile }, allPassed))
    return ok ? 0 : 1
  }
  ctx.out(rowsText(shown))
  if (runtimeProfile.status === 'profiled') {
    const { engine, serverVersion, rootless, builder, network } = runtimeProfile.profile
    const networkName = network.kind === 'podman' ? network.backend || 'unreported' : 'bridge'
    ctx.out(`Container runtime: ${engine} ${serverVersion}, ${rootless ? 'rootless' : 'rootful'}, ${builder.kind}, ${networkName}`)
  } else {
    ctx.out(`tip: ${runtimeProfile.detail} ${runtimeProfile.hint}`)
  }
  const hints = hintLines(shown)
  if (hints.length) ctx.out(['', ...hints].join('\n'))
  ctx.out('')
  ctx.out(ok ? allPassed : 'kovo doctor: required checks failed.')
  if (known === null) {
    ctx.out(`\n${where.waitText()}`)
    const late = await where.rows
    ctx.out(['', rowsText(late), ...hintLines(late)].join('\n'))
  }
  // Informational only: never changes the exit code and stays silent when offline.
  await maybePrintUpdateHint(ctx, flags, tag)
  return ok ? 0 : 1
}
