// `kovo upgrade`: in-place stack upgrade (pull what is missing, recreate, wait for /health).
import { isDeepStrictEqual } from 'node:util'
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { refuseWhileScanning } from './active-scans.mjs'
import { redactText } from './fix-prompt.mjs'
import {
  DEGRADED_DOCKER_HINT, degradedDockerRemediation, describeHealth, resolveHome,
} from './rpc.mjs'
import { ServerMismatchError, assertImagePin, assertServerNotOutdated, describePin, serverMismatchEnvelope } from './server-pin.mjs'
import { pinnedNote, updateWay } from './install-behind.mjs'
import { installUpdate } from './install-update.mjs'
import { labEngine } from './lab-engine.mjs'
import { emitWithNews, tellLabNews } from './lab-news.mjs'
import { holdAndTell } from './lab-without-record.mjs'
import { hasOlderImages, removeOlderImages } from './older-images.mjs'
import { agentCommand } from './runs.mjs'
import { scanWorkerReady } from './scan-worker.mjs'
import { followWork, refusedError, watchRefusal } from './server-refusal.mjs'
import { isUnproven } from './server-worked.mjs'
import { beforeNewServer, cmdBack, newServerWorks, orLabsAsBefore, unhealthyError } from './stack-back.mjs'
import { maybePrintUpdateHint } from './stack-release.mjs'
import {
  assertChromiumSandbox, assertDockerPreflights, compose, composeUpFailure, dockerFailure, materializeStack, pullProxyImage,
  pullStackImages,
  recordServerPin, renderPinFile, requireStack, resolveStackConfig, runCompose, stackPaths, stoppedDistroError, waitForHealth, writeAtomic,
  writeState,
} from './stack.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever, CliError, isQuestion, parseIntOption, readState, StillRunning } from './util.mjs'
import { DEFAULT_IMAGE_TAG, installSource } from './version.mjs'

/**
 * How to get a newer Kovo, for an upgrade that found the server at the version of this CLI already. Asks no network, so it does not
 * say that there is one. `command`: null when this install names one version.
 * @param {object} ctx @param {{ dir?: string }} flags @returns {{ message: string, command: string | null }}
 */
function newerKovo(ctx, flags) {
  const way = updateWay(ctx)
  if (way.kind === 'pinned') return { message: `About a newer Kovo: ${pinnedNote(way.what)}.`, command: null }
  const run = (/** @type {string} */ command, /** @type {string} */ then) =>
    ({ message: `To get a newer Kovo, if there is one, run \`${command}\`${then}`, command })
  // The commands that upgrade have to find the same Kovo home again.
  const dir = flags.dir ? kovoCommand(['--dir', flags.dir], ctx).slice('kovo'.length) : ''
  const upgradeHere = `, then \`kovo upgrade${dir}\`, which moves the server to it.`
  switch (way.kind) {
    case 'installer':
      if (!dir) return run(way.command, ', then `kovo setup --json`, which moves the server to it.')
      // `kovo setup` has no --dir. An install from git comes back with a pin of its own, and `kovo upgrade` moves no such server.
      return (ctx.installSource ?? installSource)().kind === 'installed'
        ? run(way.command, `, then, when no scan runs, \`kovo up${dir}\`, which moves the server to it.`)
        : run(way.command, upgradeHere)
    case 'npx_setup':
      if (dir) return run(way.command, upgradeHere)
      return run(way.command, '. Its setup moves the server too; if it stops before the end, `kovo setup --json` goes on with it.')
    case 'npm_global':
      return run(way.command, upgradeHere)
    case 'npx_run':
      return run(`${way.command}${dir}`, ', which moves the server to it.')
    default:
      return assertNever(way.kind, 'way to update')
  }
}

/** What an upgrade that changed no version says. @param {{ healthy: true | null, tag: string }} summary */
const sameVersion = ({ healthy, tag }) =>
  `No change of version: Kovo ${healthy ? 'runs' : 'is starting at'} ${tag}, as before. The server follows the version of this CLI.`

/**
 * `kovo upgrade`: refuse while scans are at work (unless --force; one that only waits is kept), refresh the CLI-managed stack files
 * (compose + seccomp; `.env`, compose.override.yml, and Docker volumes are never touched), pull
 * the pinned kovo + kovo-worker images the engine does not have, recreate the containers with `docker compose up -d`, and wait
 * for /health. Kovo never updates itself from inside the container. A git install (install.json pins a `sha-` image) is
 * never upgraded in place: its CLI and server move together, so upgrading means re-running the installer it came from. With a
 * newer commit that is no failure, but not done either: `env_missing` (run `remediation[].command`) with `complete: false`,
 * and its exit code with or without `--json`. An install that is the newest commit of its ref, or names one commit, is `ok`.
 * When Kovo could not check for a newer one it is an error; the installer line is given then too. While the server is still the one of
 * the CLI before, that comes first: an error with `kovo up --pull --json`, as in `kovo doctor`.
 * A release install whose server already had the version of this CLI is `ok` with `kind: 'unchanged'`, never "upgraded", and
 * `remediation` has the command that gets a newer Kovo.
 * While the new server is still at work on its database after the wait, that is `ok` too, with `next.kind: 'running'`.
 * `--back` takes an update back instead (`stack-back.mjs`), whatever way this Kovo was installed.
 */
export async function cmdUpgrade(ctx, flags, overrides = {}) {
  if (flags.back) return agentCommand(ctx, flags, 'upgrade', emit => cmdBack(ctx, flags, emit, overrides))
  const upgrade = () => orLabsAsBefore(ctx, flags, () => upgradeStack(ctx, flags))
  if (!flags.json) return upgrade()
  const started = ctx.now()
  const envelope = (status, data, remediation) => ({
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: 'upgrade',
    status,
    exitCode: agentExitCode('upgrade', status),
    data,
    warnings: [],
    remediation,
    telemetry: { durationMs: Math.max(0, Math.floor(ctx.now() - started)), runId: null },
  })
  let summary
  try {
    summary = await upgrade()
  } catch (error) {
    if (error instanceof ServerMismatchError) {
      return emitWithNews(ctx, serverMismatchEnvelope('upgrade', error, Math.max(0, Math.floor(ctx.now() - started))))
    }
    if (!(error instanceof CliError)) throw error
    const status = error.exitCode === 8 ? 'usage' : error.exitCode === 4 ? 'env_missing' : 'error'
    const message = redactText(error.message, { max: Number.POSITIVE_INFINITY })
    if (error.status === 'needs_human') return emitWithNews(ctx, envelope('needs_human', { message }, error.remediation))
    if (error instanceof StillRunning) return emitWithNews(ctx, envelope('ok', { message, next: error.next }, error.remediation))
    const fixes = error.hint ? [{ code: 'next_step', message: redactText(error.hint), command: null }] : []
    return emitWithNews(ctx, envelope(status, { message }, [...error.remediation, ...fixes]))
  }
  if (summary.kind === 'current') return emitWithNews(ctx, envelope('ok', { message: summary.message }, []))
  if (summary.kind === 'reinstall') {
    const fix = { code: 'next_step', message: `${summary.how}: ${summary.command}`, command: summary.command }
    const answer = summary.checked
      ? envelope('env_missing', { complete: false, message: summary.message }, [fix])
      : envelope('error', { message: summary.message }, [fix])
    return emitWithNews(ctx, answer)
  }
  if (summary.kind === 'unchanged') {
    const { newer, ...data } = summary
    const fixes = newer.command === null ? [] : [{ code: 'next_step', ...newer }]
    return emitWithNews(ctx, envelope('ok', { ...data, message: `${sameVersion(summary)} ${newer.message}` }, fixes))
  }
  const message = `Kovo ${summary.healthy ? 'upgraded' : 'upgrading'} to ${summary.tag}.`
  return emitWithNews(ctx, envelope('ok', { ...summary, message }, []))
}

/**
 * The new server is healthy. When a scan worker starts too, the upgrade has proven itself and Kovo's older images go; until then
 * they stay, and the next setup call checks again.
 * @param {object} ctx @param {string} home @param {(line: string) => void} log
 */
async function dropOlderImages(ctx, home, log) {
  if (!hasOlderImages(ctx, home)) return
  let worker
  try {
    worker = await scanWorkerReady(ctx, home, null)
  } catch (error) {
    if (!(error instanceof CliError) || isQuestion(error)) throw error
    worker = { kind: /** @type {const} */ ('failed'), reason: error.message }
  }
  if (worker.kind !== 'started')
    return log(`[kovo] Kept the older Kovo images: no scan worker was seen to start yet (${redactText(worker.reason)}).`)
  const older = await removeOlderImages(ctx, home)
  if (older.kind === 'done' && older.removed.length > 0) log(`[kovo] Removed older Kovo images: ${older.removed.join(', ')}.`)
}

/** Upgrade in place; with `--json` the caller wraps the returned summary in a `kovo.agent/v1` envelope. */
async function upgradeStack(ctx, flags) {
  const home = resolveHome(ctx, flags.dir)
  const config = resolveStackConfig(ctx, home, flags, { forUp: true })
  const timeoutSec = parseIntOption('timeout', flags.timeout ?? '180', { min: 1, max: 3600 })
  const log = flags.json ? () => {} : ctx.err
  if (config.pin.kind !== 'release') {
    // The installer replaces the CLI alone, and this command moves the server of a release only.
    assertServerNotOutdated(ctx, config, flags)
    const update = await installUpdate(ctx, { kind: 'patient', say: log })
    if (update.kind === 'current' || update.kind === 'pinned') {
      const why = update.kind === 'pinned' ? pinnedNote(update.what) : `this Kovo is already the newest (${update.what})`
      const message = `Nothing to upgrade: ${why}.`
      if (flags.json) return { kind: 'current', message }
      ctx.out(message)
      return 0
    }
    const pinned = describePin(config.pin)
    const message = `This Kovo was installed from git and pins the server ${pinned}; \`kovo upgrade\` never pulls a different server alone.` +
      (update.kind === 'unknown' ? ` Kovo could not check for a newer one: ${update.reason}` : '')
    const checked = update.kind === 'available'
    const how = `To upgrade${checked ? ` to ${update.what}` : ''}, re-run the installer this Kovo came from ` +
      '(the CLI and its server image move together; setup progress is kept)'
    if (flags.json) return { kind: 'reinstall', message, how, command: update.command, checked }
    if (!checked) throw new CliError(message, { hint: `${how}: ${update.command}` })
    ctx.out(message)
    ctx.out(`${how}: ${update.command}`)
    return agentExitCode('upgrade', 'env_missing')
  }
  requireStack(config)
  const before = readState(home)
  const previousTag = before.tag ?? null

  const version = await runCompose(ctx, config, ['version', '--short'], { cwd: ctx.cwd })
  if (version.code !== 0) throw dockerFailure('`docker compose version`', version)
  await assertDockerPreflights(ctx, config)

  const said = new Set()
  const say = (/** @type {string} */ line) => void (said.has(line) || (said.add(line), log(line)))
  const words = { verb: 'upgrade', doing: 'upgrading', does: 'Upgrading restarts Kovo', keeps: true, say }
  const early = await refuseWhileScanning(ctx, config, flags, words)
  // Before anything else of Kovo starts, also when Docker was on. It can stop a lab, and a scan can be at work on that one.
  await holdAndTell(ctx, () => labEngine(ctx, home, config), home)

  if (!flags.tag) await maybePrintUpdateHint(ctx, flags, DEFAULT_IMAGE_TAG)

  // An image that is there is used as it is, so no tag moves (KOVO_IMAGE may name one the user built). One that is not the
  // pin is refused before the stack files name it or anything restarts.
  const pulled = await pullStackImages(ctx, config, flags)
  await assertImagePin(ctx, config, flags)
  // The download can take long: a scan can have started or gone on since.
  const scans = await refuseWhileScanning(ctx, config, flags, words, early)
  tellLabNews(ctx, scans.kept)
  const files = materializeStack(home, { now: ctx.now })
  for (const backup of files.backups) log(`[kovo] Backed up your edited stack file to ${backup}`)
  writeAtomic(stackPaths(home).pin, renderPinFile(config))
  await beforeNewServer(ctx, config, log)
  writeState(home, { tag: config.tag, port: config.port, bind: config.bind, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage })
  await pullProxyImage(ctx, config, flags)

  log(`[kovo] Recreating containers in ${home} (data volumes kept) ...`)
  const refused = await watchRefusal(ctx, config)
  const up = await compose(ctx, config, ['up', '-d', '--no-build'])
  if (up.code !== 0) {
    throw await stoppedDistroError(ctx, config, `\`docker compose up -d\` failed (exit ${up.code})`) ?? await composeUpFailure(ctx, up)
  }
  const server = await recordServerPin(ctx, config, flags)

  let healthy = null
  if (flags.wait !== false) {
    log(`[kovo] Waiting for ${config.url}/health (timeout ${timeoutSec}s) ...`)
    const health = await waitForHealth(ctx, { url: config.url, origin: config.origin }, timeoutSec, refused, followWork(ctx, config, flags))
    if (health.refusal) throw await refusedError(ctx, config, health.refusal)
    if (!health.ok) {
      const last = describeHealth(health)
      if (health.degraded) {
        throw new CliError(`Kovo ${config.tag} started but its Docker engine is unavailable (${last}).`, {
          hint: `${DEGRADED_DOCKER_HINT} Then run: ${degradedDockerRemediation(flags.dir).command}`,
        })
      }
      const failure = `Kovo did not become healthy within ${timeoutSec}s after upgrading to ${config.tag} (last: ${last})`
      throw await stoppedDistroError(ctx, config, failure) ??
        await unhealthyError(ctx, config, 'upgrade', flags, failure, 'Inspect `kovo logs --service kovo`.')
    }
    healthy = true
    newServerWorks(config)
    const sandbox = await assertChromiumSandbox(ctx, config)
    if (sandbox.kind === 'unknown') log(`[kovo] Chromium sandbox: ${sandbox.detail}`)
    await dropOlderImages(ctx, home, log)
  }

  // The saved tag alone does not tell: an upgrade that failed half way, or took longer than its wait, has saved the new one.
  const same = !isUnproven(before) && previousTag === config.tag &&
    before.kovoImage === config.kovoImage && before.workerImage === config.workerImage &&
    isDeepStrictEqual(before.server?.running, server.running)
  const summary = {
    ...(same ? { kind: 'unchanged', newer: newerKovo(ctx, flags) } : { kind: 'upgraded' }),
    dir: home,
    url: config.origin,
    from: previousTag,
    tag: config.tag,
    kovoImage: config.kovoImage,
    workerImage: config.workerImage,
    pulled,
    files,
    server,
    healthy,
    activeScans: { checked: scans.checked, count: scans.active.length },
    forced: Boolean(flags.force && (scans.active.length || !scans.checked)),
  }
  if (flags.json) return summary
  ctx.out('')
  if (summary.kind === 'unchanged') ctx.out(`  ${sameVersion(summary)}`)
  else ctx.out(`  ${healthy ? 'Upgraded' : 'Upgrading'} Kovo to ${config.tag}${previousTag && previousTag !== config.tag ? ` (from ${previousTag})` : ''}`)
  ctx.out(`  URL        : ${config.origin}${healthy ? '' : '  (starting — check `kovo status`)'}`)
  ctx.out(`  Images     : ${config.kovoImage}, ${config.workerImage}`)
  ctx.out(`  Stack dir  : ${home} (.env and data volumes kept)`)
  ctx.out('')
  if (summary.kind === 'unchanged') ctx.out(`  ${summary.newer.message}`)
  return 0
}
