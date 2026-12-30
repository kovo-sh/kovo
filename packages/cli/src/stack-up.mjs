// `kovo up`: start the stack, sign in, and bring back the labs that `kovo down` stopped.
import { AGENT_SCHEMA_VERSION, agentExitCode, emitAgentEnvelope } from './agent-envelope.mjs'
import { labsToBringBack } from './lab-folders.mjs'
import { resolveHome } from './rpc.mjs'
import { closeSandboxFolders } from './sandbox-folders.mjs'
import { sandboxUse } from './sandbox-use.mjs'
import { ServerMismatchError, serverMismatchEnvelope } from './server-pin.mjs'
import { jobDeps, startStoppedLabs } from './setup-jobs.mjs'
import { loginLocal, startStack } from './stack.mjs'
import { resolveStackConfig } from './stack-engine.mjs'
import { CliError } from './util.mjs'

/**
 * Start the restore of the labs `kovo down` stopped, each in its background job.
 * @returns {Promise<{ starting: string[], off: { repo: string, reason: string }[] }>} their app folders, and those of labs that stay off
 */
async function bringLabsBack(ctx, home, overrides) {
  if (labsToBringBack(home).length === 0) return { starting: [], off: [] }
  return startStoppedLabs(ctx, home, { ...jobDeps, ...overrides }, null)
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
  const folders = await closeFolders(ctx, flags)
  let config, summary
  try {
    ({ config, summary } = await startStack(ctx, flags))
    summary.warnings.unshift(...folders)
  } catch (error) {
    if (!(flags.json && error instanceof ServerMismatchError)) throw error
    const envelope = serverMismatchEnvelope('up', error, Math.max(0, Math.floor(ctx.now() - started)))
    return emitAgentEnvelope(envelope, { write: ctx.write })
  }
  let pairing = null
  if (summary.healthy) {
    try {
      pairing = (await loginLocal(ctx, config)).pairing
    } catch (error) {
      if (!flags.json) ctx.err(`[kovo] Could not mint a pairing link: ${error.message}`)
    }
  }
  const { starting: labs, off } = await bringLabsBack(ctx, summary.dir, overrides.setup)
  summary.warnings.push(...off.map(({ reason }) => ({ code: 'lab_led_elsewhere', message: reason })))
  const result = { ...summary, pairingUrl: pairing?.url ?? null, pairingExpiresAt: pairing?.expiresAt ?? null, labs }
  if (flags.json) return emitAgentEnvelope(upEnvelope(result, Math.max(0, Math.floor(ctx.now() - started))), { write: ctx.write })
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
  for (const { code, message } of summary.warnings) if (code === 'lab_led_elsewhere') ctx.out(`  Lab        : ${message}`)
  ctx.out(`  Stack dir  : ${summary.dir}`)
  ctx.out('')
}
