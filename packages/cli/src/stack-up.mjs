// `kovo up`: start the stack, sign in, and bring back the labs that `kovo down` stopped or that run by halves.
import { askBeforeNewServer } from './active-scans.mjs'
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { labEngine } from './lab-engine.mjs'
import { emitWithNews, takeLabNews } from './lab-news.mjs'
import { holdAndTell, labsOffWarnings } from './lab-without-record.mjs'
import { unreadWithoutFolder } from './lab-now.mjs'
import { resolveHome } from './rpc.mjs'
import { closeSandboxFolders } from './sandbox-folders.mjs'
import { sandboxUse } from './sandbox-use.mjs'
import { ServerMismatchError, serverMismatchEnvelope, serverOutdated } from './server-pin.mjs'
import { jobDeps, settleOtherLabs, startStoppedLabs } from './setup-jobs.mjs'
import { tellOff } from './labs-off.mjs'
import { loginLocal, startStack, upLines } from './stack.mjs'
import { resolveStackConfig } from './stack-engine.mjs'
import { repairState } from './state-repair.mjs'
import { CliError, isQuestion } from './util.mjs'

/**
 * Start the restore of the labs that have to come back, one after the other in the background.
 * @returns {Promise<{ starting: string[], off: { repo: string, reason: string }[] }>} their app folders, and those of labs that stay off
 */
async function bringLabsBack(ctx, home, overrides) {
  const deps = { ...jobDeps, ...overrides }
  await settleOtherLabs(ctx, home, deps, null)
  return startStoppedLabs(ctx, home, deps, null, 'all')
}

/**
 * Before the stack starts: the sandbox of an older Kovo restarts once, so that it shares no folders with this computer.
 * @returns {Promise<{ code: string, message: string }[]>} the warnings of `kovo up`
 */
async function closeFolders(ctx, flags) {
  const config = resolveStackConfig(ctx, resolveHome(ctx, flags.dir), flags, { forUp: true })
  const scanUse = async () => (await sandboxUse(ctx, config.home)).scans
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
  const repaired = await repairState(ctx, resolveHome(ctx, flags.dir), flags)
  if (repaired !== null && !flags.json) ctx.err(`[kovo] ${repaired}`)
  const planned = resolveStackConfig(ctx, resolveHome(ctx, flags.dir), flags, { forUp: true })
  const engineOf = () => (overrides.setup?.labEngine ?? labEngine)(ctx, planned.home, planned)
  // Before a lab stops, which the scan can be at work on. `startStack` looks again, at the container too: a repaired file does not say
  // which server runs.
  if (repaired === null && serverOutdated(ctx, planned.home)) await askBeforeNewServer(ctx, planned, flags, upLines(ctx, flags))
  // Before anything else of Kovo starts, also when Docker was on.
  await holdAndTell(ctx, engineOf, planned.home)
  const folders = await closeFolders(ctx, flags)
  let config, summary
  try {
    ({ config, summary } = await startStack(ctx, flags))
    summary.warnings.unshift(...(repaired === null ? [] : [{ code: 'state_file_repaired', message: repaired }]), ...folders)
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
  const why = [...tellOff(ctx, summary.dir, off), ...unreadWithoutFolder(ctx, summary.dir).map(({ reason }) => reason)]
  summary.warnings.push(...why.map(message => ({ code: 'lab_led_elsewhere', message })))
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
  for (const { code, message } of summary.warnings) if (code === 'scans_kept') ctx.out(`  Scans      : ${message}`)
  ctx.out(`  Stack dir  : ${summary.dir}`)
  ctx.out('')
}
