// `kovo lab boot` and `kovo lab down`.
import { dropOutdatedReady, peekJob } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labProjectName, LAB_COMPOSE_FILE } from './lab-boot.mjs'
import { buildHostsNote } from './lab-build-hosts.mjs'
import { purgeLabClerk } from './lab-clerk.mjs'
import { signInOrigins } from './lab-idp.mjs'
import { planLab } from './lab-plan.mjs'
import { saveLabEntry } from './lab-state.mjs'
import { labScopedEmit, resolveLabRepo } from './lab-repo.mjs'
import { SUPABASE_NAME } from './lab-supabase.mjs'
import { scopeVendorQuestions } from './lab-vendors.mjs'
import { resolveHome } from './rpc.mjs'
import { labProjectId, loadSetupState } from './setup-state.mjs'
import { recordLabBoot } from './lab-boot-consent.mjs'
import { commitOfferText, labCommitOffer } from './lab-commit-offer.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { labSource } from './setup-windows.mjs'
import { normalizeRemediation, remediation } from './setup-recovery.mjs'
import {
  JOB_WAIT_MS,
  LAB_BOOT,
  labData,
  labJobName,
  labLiveness,
  labOutcome,
  liveLabBoot,
  pollLabTask,
  progressText,
  runningJobData,
} from './setup-jobs.mjs'
import { CliError } from './util.mjs'
import { setupDeps } from './setup-deps.mjs'

/** @typedef {Extract<import('./setup-jobs.mjs').LabJobResult, { kind: 'ready' }>} ReadyLab */

/**
 * The addresses the app's pages may call that this computer's browser cannot use: the lab's Supabase gateway and sign-in
 * fakes answer only inside the lab, and so does the app's own origin when its port is not among the opened ones.
 * @param {ReadyLab} result @param {number[]} openedPorts @returns {string[]}
 */
function labOnlyAddresses(result, openedPorts) {
  const app = new URL(result.origin)
  const appPort = Number(app.port || (app.protocol === 'https:' ? 443 : 80))
  return [
    ...(openedPorts.includes(appPort) ? [] : [`the app's lab address (${app.origin})`]),
    ...result.vendors.flatMap(v => (v.vendor === SUPABASE_NAME ? [`the Supabase gateway (${v.url})`] : [])),
    ...signInOrigins(result.vendors).map(({ label, origin }) => `the lab's fake ${label} (${origin})`),
  ]
}

/**
 * Where the user can open the lab on this computer and what does not work there, or '' when no port is published.
 * @param {ReadyLab} result
 */
function openHereText(result) {
  if (result.hostPorts.kind !== 'ports') return ''
  const opened = result.hostPorts.ports.flatMap(p => (p.kind === 'forwarded' || p.kind === 'published' ? [p] : []))
  if (opened.length === 0) return ''
  const open = ` Open it on this computer at ${opened.map(p => p.url).join(', ')}.`
  const labOnly = labOnlyAddresses(result, opened.map(p => p.port))
  if (labOnly.length === 0) return open
  return `${open} Pages that call any of these work only through Kovo's own browser, because they answer only inside the lab: ` +
    `${labOnly.join(', ')}.`
}

/**
 * Before a boot hands out the "ready" an earlier job left unread: when that lab is down by now (e.g. a reboot), forget it,
 * so this call boots again. That "ready" proves `repo`'s lab was booted even where setup recorded no boot of it (another
 * `--repo`, or a first boot nobody polled to its end), so {@link labLiveness} is asked about `repo` as a booted app.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {string} repo
 * @param {import('./setup-jobs.mjs').JobDeps} deps @param {number} deadline
 */
async function dropReadyOfDownLab(ctx, home, state, repo, deps, deadline) {
  const name = labJobName(repo)
  const left = peekJob(home, name, ctx.now())
  if (left?.kind !== 'finished' || left.result.kind !== 'ready') return
  const at = new Date(ctx.now()).toISOString()
  const steps = { ...state.steps, lab_boot: { status: 'done', at } }
  const live = await labLiveness(ctx, home, { ...state, app: { kind: 'repo', path: repo }, steps }, deps, deadline)
  if (live.kind === 'down' || live.kind === 'unrecorded') dropOutdatedReady(home, name, ctx.now())
}

export async function cmdLabBoot(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab boot', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const state = loadSetupState(home, ctx.now())
    const lab = await resolveLabRepo(ctx, flags, deps, state)
    const { repo, selectedRepo } = lab
    const emit = labScopedEmit(plainEmit, lab)
    const port = flags.port === undefined ? null : Number(flags.port)
    if (port !== null && !(/^\d+$/.test(flags.port) && port >= 1 && port <= 65535))
      throw new CliError('--port must be a TCP port between 1 and 65535.', { exitCode: 8 })
    if (flags.plan) {
      const plan = planLab(repo, flags.service, port)
      saveLabEntry(home, labProjectName(repo), plan)
      const message = `Kovo will open the lab at ${plan.origin}. Nothing was started; later boots test this service and port. ` +
        "Set the app's own public URL variables to it in the lab file, then boot."
      const command = `${LAB_BOOT} --service ${plan.service} --port ${plan.port}`
      return emit('ok', message, plan, [remediation('Boot the lab once the lab file is written', command)])
    }

    const deadline = ctx.now() + JOB_WAIT_MS
    await dropReadyOfDownLab(ctx, home, state, repo, deps, deadline)
    // A poll of a boot under way keeps its source: the repo is copied (into the WSL distro) only when a boot starts.
    const live = liveLabBoot(home, repo, ctx.now())
    const source = live?.source ?? (await labSource(ctx, deps, deps.runtime(ctx, false), repo))
    if (source.kind === 'blocked')
      return emit('error', redactText(source.reason), {}, normalizeRemediation(source.remediation))
    const composeFile = flags['compose-file'] ?? LAB_COMPOSE_FILE
    // In a terminal, vendor questions are asked here before the boot; an agent gets them in the envelope.
    if (!flags.json && (overrides.interactive ?? Boolean(process.stdin.isTTY && process.stderr.isTTY)))
      await deps.askLabVendors(repo)
    const projectId = labProjectId(state, repo)
    const task = live?.task ?? {
      kind: 'lab_boot', repo, labRoot: source.path, source: source.kind, composeFile,
      service: flags.service ?? null, port, projectId, learnBuildHosts: flags['learn-build-hosts'] ?? false,
    }
    // Boots take minutes: the boot runs in the per-lab background job (shared with setup) and this call polls it.
    const poll = await pollLabTask(ctx, home, task, deps, deadline, 'agent')
    if (poll.kind === 'running') {
      return emit(
        'ok',
        `Lab boot in progress: ${progressText(poll.progress)}. Check again in about 30 seconds.`,
        { job: runningJobData(poll), source },
        [remediation('Check the lab boot again', LAB_BOOT)],
      )
    }
    const finished = poll.kind === 'finished' ? poll.result : { kind: 'error', reason: poll.reason, fixes: [] }
    // Option commands in data.vendorQuestions keep `--repo`, like the remediation commands.
    const result =
      finished.kind === 'vendor_choice' ? { ...finished, questions: scopeVendorQuestions(lab, finished.questions) } : finished
    const data = { ...labData(result), source }
    const outcome = labOutcome(result, data)
    if (selectedRepo === repo) recordLabBoot(home, outcome, ctx.now)
    if (result.kind === 'needs_human' || result.kind === 'vendor_choice')
      return emit('needs_human', result.reason, data, outcome.fixes)
    if (result.kind === 'lab_file_missing') return emit('lab_file_needed', outcome.reason, data, outcome.fixes)
    if (result.kind === 'cancelled') return emit('ok', outcome.reason, data, outcome.fixes)
    if (result.kind === 'failed' || result.kind === 'error') {
      if (!flags.json)
        for (const entry of data.logs)
          for (const line of entry.lines) ctx.err(`  ${entry.name}: ${line}`)
      return emit('lab_boot_failed', outcome.reason, data, outcome.remediation)
    }
    const vendors = result.vendors.map(v => ` ${v.note}.`).join('')
    const routes = result.vendors.flatMap(v => v.routes)
    const routed = routes.length ? ` Routed inside the lab: ${routes.join(', ')}.` : ''
    const notes = `${openHereText(result)}${vendors}${routed}${buildHostsNote(result.buildHosts)}${commitOfferText(labCommitOffer(repo))}`
    return emit('ok', `The lab is healthy and Kovo reaches it at ${data.origin}.${notes}`, data, [
      remediation('Continue setup'),
    ])
  })
}

export async function cmdLabDown(ctx, flags, overrides = {}) {
  return onboardingCommand(ctx, flags, 'lab down', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(ctx)
    const lab = await resolveLabRepo(ctx, flags, deps, loadSetupState(home, ctx.now()))
    const { repo } = lab
    const emit = labScopedEmit(plainEmit, lab)
    const project = labProjectName(repo)
    const retry = [remediation('Retry removing the lab', flags.purge ? 'kovo lab down --purge --json' : 'kovo lab down --json')]
    // A boot or restore under way holds the lab (its background job): stop it before removing what it is using.
    const stop = await deps.stopLabJob(home, repo)
    if (stop.kind === 'failed') return emit('error', stop.reason, {}, retry)
    const result = await deps.labDown(deps.labEngine(ctx, home), home, project, flags.purge ? 'remove' : 'keep')
    if (result.kind === 'failed') return emit('error', redactText(result.reason), result, retry)
    const stopped =
      stop.kind === 'stopped'
        ? `Stopped the lab ${stop.task === 'lab_boot' ? 'boot' : 'restore'} that was under way (it was ${stop.was}). `
        : ''
    const removed = result.removed.length
      ? `Removed the lab (${result.removed.join(', ')}).`
      : stopped === '' ? 'No lab was running for this app.' : 'It had started no lab containers yet.'
    const message = `${stopped}${removed}`
    if (!flags.purge) return emit('ok', message, result)
    // The keys of the Clerk development app Kovo created for the lab (`lab-clerk.mjs`); a plain down keeps them for reuse.
    const purged = purgeLabClerk(home, project)
      ? ' Deleted the keys of the Clerk development app Kovo created for this lab (the unclaimed app stays at Clerk, unused).'
      : ''
    return emit('ok', `${message}${purged}`, result)
  })
}
