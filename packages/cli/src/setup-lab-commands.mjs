// `kovo lab boot`, `kovo lab stop` and `kovo lab down`.
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { WAIT_UNTIL_OVER } from './agent-wait.mjs'
import { dropRead, isStop, JOB_POLL_MS, markRead, peekJob, readJob, seeJob, seenStop, unreadableJob } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labProjectName, LAB_COMPOSE_FILE } from './lab-boot.mjs'
import { failed, notCoveredNote } from './lab-boot-result.mjs'
import { buildHostsNote } from './lab-build-hosts.mjs'
import { databaseNote } from './lab-database.mjs'
import { forgetEndedSessions } from './lab-down.mjs'
import { purgeLabClerk } from './lab-clerk.mjs'
import { keptText, lostByStop } from './lab-stop-loses.mjs'
import {
  clearStoppedByDown, clearStoppedByUser, hasNoStartRecord, isYesFor, labFilePlace, leadsNow, markStoppedByUser, mayLeadAway,
  neverLooked, wasStarted, yesTo,
} from './lab-folders.mjs'
import { dropEndedStarts } from './lab-held-files.mjs'
import { signInOrigins } from './lab-idp.mjs'
import { restLab } from './lab-stop.mjs'
import { otherPlace, settleBefore, whyAsk, whyUnreadable } from './nested-labs.mjs'
import { tellPast } from './lab-news.mjs'
import { planOf } from './lab-now.mjs'
import { refuseThroughLink } from './lab-without-record.mjs'
import { planLab } from './lab-plan.mjs'
import { unreadableLab, unreadError } from './lab-own-files.mjs'
import { readLabRecord } from './lab-record.mjs'
import { olderFiles, standingLab } from './lab-standing.mjs'
import { labFileOf, savedLabEntry, saveLabEntry, saveLabFile, unusualLabFile } from './lab-state.mjs'
import { labCommand, labCommandEmit, labScopedEmit, passedOverFolder, resolveLabRepo } from './lab-repo.mjs'
import { SUPABASE_NAME } from './lab-supabase.mjs'
import { askedLater, jobReport, settleReport } from './reports.mjs'
import { resolveHome } from './rpc.mjs'
import { offSinceDown } from './runtime/index.mjs'
import { leavingMachineAsFound, ownDockerOff } from './sandbox-stop.mjs'
import { labProjectId, loadSetupState } from './setup-state.mjs'
import { recordLabBoot, recordOtherLabBoot } from './lab-boot-consent.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { localConnection, remediation, WAIT_FIX } from './setup-recovery.mjs'
import { LAB_BOOT } from './setup-job-report.mjs'
import { appendSetupLog } from './setup-log.mjs'
import {
  bootFlags, bootSource, dropEndedRestore, dropOutdatedReady, dropQuestion, dropReadyOfDownLab, JOB_WAIT_MS, keepYes, keptStart,
  labBootEntry, labBootTask, labData, labJobName, labOutcome, labWarnings, pollLabTask, progressText, readQuestion, runningJobData,
  throwQuestion, yesFor,
} from './setup-jobs.mjs'
import { inTerminal, labJobEnd, untilJobEnds, watchLab } from './terminal-jobs.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, isQuestion } from './util.mjs'
import { setupDeps } from './setup-deps.mjs'

/**
 * @typedef {import('./setup-jobs.mjs').LabJobResult} LabJobResult
 * @typedef {Extract<LabJobResult, { kind: 'ready' }>} ReadyLab
 */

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
    ...result.vendors.flatMap(v => (v.vendor === SUPABASE_NAME && v.use === 'fake' ? [`the Supabase gateway (${v.url})`] : [])),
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
 * The lab file this app has, when the one a boot is to read is not there; null when that one is there, or the app has none yet.
 * @param {string} home @param {string} repo @param {string} composeFile @returns {string | null} relative to `repo`
 */
function labFileInstead(home, repo, composeFile) {
  if (existsSync(resolve(repo, composeFile))) return null
  const known = labFileOf(home, repo)
  return existsSync(resolve(repo, known)) ? known : null
}

export async function cmdLabBoot(host, given, overrides = {}) {
  const terminal = !given.json && inTerminal(overrides)
  const watch = watchLab({ ...host, terminal }, given, overrides)
  const caller = watch.ctx
  return onboardingCommand({ ...host, terminal }, given, 'lab boot', watch.answers(async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(caller)
    const state = loadSetupState(home, caller.now())
    const lab = await resolveLabRepo(caller, home, given, deps, state)
    const { repo, selectedRepo } = lab
    /** A boot with a yes that Kovo keeps goes on with it, and with the flags it was given. */
    const kept = given.plan || given['same-app'] ? null : keptStart(home, repo)
    const flags = kept === null ? given : { ...bootFlags(kept), ...given }
    // The user's yes goes with the boot, and only the start writes it down: whatever ends the boot before that leaves the lab as it is.
    const sameApp = flags['same-app'] ? yesTo(repo) : kept?.sameApp ?? null
    /** @type {number | null} */
    let bootMs = null
    const onJobEnded = (/** @type {number} */ tookMs) => {
      bootMs = tookMs
    }
    const ctx = { ...caller, onJobEnded, ...(sameApp === null ? {} : { sameApp }) }
    /** What had to stop before this lab may run. @type {string[]} */
    let settled = []
    const composeFile = flags['compose-file'] ?? LAB_COMPOSE_FILE
    /** Null when the boot will refuse the file for its place: then no command names it, and Kovo does not remember it. */
    const filePlace = labFilePlace(repo, composeFile)
    const asked = flags['compose-file'] === undefined ? null : filePlace
    /** The lab file that the commands in the answer are about. @type {string | null} */
    let labFile = asked === null ? lab.labFile : unusualLabFile(repo, asked)
    /** What else the user has to know: a flag was not taken. */
    let missedFlags = ''
    /** Of a lab that they said belongs to this app, and that starts now. */
    let goesOn = ''
    // The command for the current folder has what was typed, and not the flags that Kovo kept for the lab of this app.
    const call = /** @type {const} */ ({ command: 'boot', flags: given, positionals: [], folderFlag: '--repo' })
    const emit = (status, message, data = {}, fixes = [], warnings = []) => {
      // The answer about a lab that stands has what its start could not check or had to stop, which can be the same.
      const more = settled.filter(text => !warnings.some(({ message: said }) => said === text))
      return labCommandEmit(plainEmit, { ...lab, labFile }, call)(
        status, `${message}${status === 'ok' ? goesOn : ''}${missedFlags}`, data, fixes,
        [...warnings, ...more.map(text => ({ code: 'lab_stopped', message: text }))])
    }
    const refuse = (reason, fixes) => emit('lab_boot_failed', reason, labData(failed('start', 'kovo', [], reason, fixes)), fixes)
    // Before anything of the lab is read, changed or started.
    const unread = whyUnreadable(home, repo)
    if (unread !== null) return refuse(unread.reason, [])
    /** The answer when somebody has stopped the start that this call goes by: it starts nothing then. Else null. */
    const answerStopped = () => {
      const result = /** @type {LabJobResult | null} */ (seenStop(ctx, home, labJobName(repo)))
      if (result === null) return null
      if (watch.kind === 'watched') watch.end('stopped')
      const data = { ...labData(result), source: bootSource(home, repo, ctx.now(), { kind: 'finished', result }) }
      const { reason, fixes } = labOutcome(result, data, ctx)
      return emit('ok', reason, data, fixes)
    }
    if (!flags.plan) seeJob(ctx, home, labJobName(repo))
    /** The restore of this lab at work, else null. */
    const restoring = () => {
      const job = peekJob(home, labJobName(repo), ctx.now())
      return job?.kind === 'running' && readJob(home, labJobName(repo))?.task.kind === 'lab_restore' ? job : null
    }
    // Its end is not that of a boot. A person waits for it here, where an agent calls again.
    if (watch.kind === 'watched' && !flags.plan && restoring() !== null) {
      watch.begin(labCommand({ ...lab, labFile }, 'kovo lab boot'))
      await untilJobEnds(async () => {
        const job = restoring()
        if (job === null) return job
        ctx.onJobProgress(job)
        await ctx.sleep(JOB_POLL_MS)
        return job
      }, job => job !== null)
      const stopped = answerStopped()
      if (stopped !== null) return stopped
    }
    // How a start of before ended says nothing about this one.
    if (!flags.plan) await settleReport(ctx, home, jobReport(labJobName(repo)), deps, askedLater)
    const question = flags.plan ? null : readQuestion(ctx, home, labJobName(repo))
    // It says what that job stopped, too. With a yes there is nothing left to ask.
    if (sameApp === null) throwQuestion(question)
    else if (question !== null) tellPast(ctx, question)
    const project = labProjectName(repo)
    // Only a start writes the record of it and gives the lab its restart policies back.
    const unrecorded = hasNoStartRecord(home, project)
    // So a "ready" that nobody has read is of a start before that.
    if (!flags.plan && unrecorded && neverLooked(home, project)) dropOutdatedReady(ctx, home, labJobName(repo))
    /** A boot with that yes is at work, or nobody has read how it ended: this call is about that one. */
    const isUnderWay = readJob(home, labJobName(repo))?.read !== true && yesFor({}, home, repo) !== null
    const named = { asked: asked ?? undefined }
    /** What the yes is about; null: nothing had to be asked. */
    const place = isUnderWay ? null : otherPlace(ctx, home, repo, named)
    const elsewhere = isYesFor(sameApp, repo) && place?.kind !== 'elsewhere' ? null : place
    // Before anything of the lab is read, changed or started: it is the lab of another app.
    if (elsewhere?.kind === 'unclear') return emit('needs_human', elsewhere.reason, {}, elsewhere.fixes)
    if (elsewhere !== null) {
      // What an earlier start left running stops too. With Docker off nothing runs, and asking it would start it.
      if (!(await ownDockerOff(ctx, home))) settled = (await settleBefore(ctx, () => deps.labEngine(ctx, home), home, repo)).said
      const { kind, reason, fixes } = elsewhere
      return kind === 'back' ? emit('needs_human', reason, {}, fixes) : refuse(reason, fixes)
    }
    const port = flags.port === undefined ? null : Number(flags.port)
    if (port !== null && !(/^\d+$/.test(flags.port) && port >= 1 && port <= 65535))
      throw new CliError('--port must be a TCP port between 1 and 65535.', { exitCode: 8 })
    const task = labBootTask(repo, {
      composeFile, service: flags.service ?? null, port, projectId: labProjectId(state, repo),
      learnBuildHosts: flags['learn-build-hosts'] ?? false, force: flags.force ?? false, sameApp,
    })
    if (!flags.plan) {
      try {
        await refuseThroughLink(ctx, home, { repo, asked: named.asked })
      } catch (error) {
        if (sameApp !== null && isQuestion(error)) error.message += keepYes(ctx, home, task)
        throw error
      }
    }
    if (flags.plan) {
      const plan = planLab(repo, flags.service, port, savedLabEntry(home, labProjectName(repo)))
      // The address of the other app would end up in the lab file of this folder's.
      const here = passedOverFolder(lab, call)
      if (here !== null)
        return labScopedEmit(plainEmit, lab)('ok', `${here.says} So Kovo gives no address and saved nothing.`, {}, [
          remediation('Ask for the address of the app in the current folder', here.command),
        ])
      saveLabEntry(home, labProjectName(repo), plan)
      const message = `Kovo will open the lab at ${plan.origin}. Nothing was started; later boots test this service and port. ` +
        "Set the app's own public URL variables to it in the lab file, then boot."
      return emit('ok', message, plan, [remediation('Boot the lab once the lab file is written', labBootEntry(plan, ctx))])
    }

    /** A job at work, or the end of a boot that nobody has read, is what this call is about, whatever lab file it names. */
    const isAboutJob = () => {
      const job = readJob(home, labJobName(repo))
      return job !== null && job.read !== true && (job.task.kind !== 'lab_restore' || restoring() !== null)
    }
    const deadline = ctx.now() + JOB_WAIT_MS
    // How the start with the other app ended says nothing about this one.
    if (place?.kind === 'back') markRead(ctx, home, labJobName(repo), () => true)
    // Before anything is stopped, dropped or started: a slip in the name changes nothing.
    let instead = isAboutJob() ? null : labFileInstead(home, repo, composeFile)
    if (instead === null) {
      // The user knows how the last boot ended (`kovo lab down` stopped it, or `kovo status` showed its failure): this call boots.
      // A yes that the start had goes with it: where one is needed, Kovo asks again.
      dropRead(home, labJobName(repo), ctx.now(), () => true)
      dropEndedRestore(ctx, home, repo)
      await dropReadyOfDownLab(ctx, home, state, repo, deps, deadline)
      if (!isAboutJob()) instead = labFileInstead(home, repo, composeFile)
    }
    // Asking a Docker that is off would start it: then the job of the boot asks, once Kovo is on.
    const mayAsk = sameApp === null && !isAboutJob() && !wasStarted(home, project) && mayLeadAway(leadsNow(repo)) &&
      !(await ownDockerOff(ctx, home))
    const unasked = mayAsk ? await whyAsk(ctx, () => deps.labEngine(ctx, home), home, repo, { ...named, sameApp }) : null
    if (unasked?.kind === 'unchecked') return refuse(unasked.reason, [])
    if (unasked?.kind === 'unknown') return refuse(unasked.reason, [remediation('Try again once Docker answers', LAB_BOOT)])
    if (unasked !== null) return emit('needs_human', unasked.reason, {}, unasked.fixes)
    if (instead !== null) {
      labFile = unusualLabFile(repo, instead)
      const message = `${resolve(repo, composeFile)} is not there. The lab file of this app is ${instead}. Nothing was started or changed.`
      return emit('usage', message, { labFile: { kind: 'missing' } }, [remediation(`Boot the lab with ${instead}`, LAB_BOOT)])
    }
    const stopped = answerStopped()
    if (stopped !== null) return stopped
    // The user wants the lab again, however this boot ends: after a failure setup and status tell that one, and not the stop before it.
    clearStoppedByUser(home, labProjectName(repo))
    if (isAboutJob() || filePlace === null) labFile = lab.labFile
    else {
      labFile = unusualLabFile(repo, filePlace)
      saveLabFile(home, repo, filePlace)
    }
    // In a terminal, vendor questions are asked here before the boot; an agent gets them in the envelope.
    if (watch.kind === 'watched') await watch.pausedFor(() => deps.askLabVendors(repo, args => ctx.runner('git', args, {})))
    // This call only tells of a start that is there already, which knows nothing of an entry named now.
    const started = isAboutJob() ? readJob(home, labJobName(repo))?.task : null
    const missed = started && /** @type {const} */ (['service', 'port']).some(name =>
      task[name] !== null && (started.kind !== 'lab_boot' || started[name] !== task[name]))
    if (missed)
      missedFlags = ' Kovo did not take --service and --port from this call: the lab was being started already, without them. Once that '
        + 'start has ended, run this command again with both.'
    // One call too many after "healthy" must not start the lab again; what asks for a new start always gets one.
    const anew = flags.force || task.learnBuildHosts || unrecorded || place !== null || (await offSinceDown(ctx, home))
    if (place?.kind === 'back') {
      // What the last start left is the other app: its containers. With Kovo off nothing runs.
      const stop = (await offSinceDown(ctx, home)) ? null : await restLab(ctx, deps.labEngine(ctx, home), home, project, {
        stopped: 'The lab was stopped: another `kovo lab boot` starts it anew.',
      })
      if (stop?.kind === 'failed') {
        const reason = `Kovo did not start the lab of ${repo}, because it could not stop what the last start left of it, with the app in ` +
          `${place.then}: ${redactText(stop.reason)}.`
        return refuse(reason, place.fixes)
      }
      goesOn = ` The lab goes on with the data in its volumes. Its last start used the app in ${place.then}, which may have changed ` +
        'that data.'
    }
    // A lab that stands is answered for without a start, which would look itself.
    if (!anew) settled = (await settleBefore(ctx, () => deps.labEngine(ctx, home), home, repo)).said
    const standing = anew ? null : await standingLab(ctx, home, task, deps, deadline)
    // Boots take minutes: the boot runs in the per-lab background job (shared with setup) and this call polls it, for a person until it
    // ends. A restore at work is only reported to an agent: its end is not that of a boot, so the call after it boots.
    const follow = () => {
      if (watch.kind === 'reported') return restoring() ?? pollLabTask(ctx, home, task, deps, deadline, 'agent')
      watch.begin(labCommand({ ...lab, labFile }, 'kovo lab boot'))
      return labJobEnd(ctx, home, task, deps)
    }
    const poll = standing === null ? await follow() : { kind: /** @type {const} */ ('finished'), result: standing }
    const source = bootSource(home, repo, ctx.now(), poll)
    if (poll.kind === 'running') {
      return emit(
        'ok',
        `Lab boot in progress: ${progressText(poll.progress)}. ${WAIT_UNTIL_OVER}`,
        { job: runningJobData(poll), source },
        [WAIT_FIX],
      )
    }
    const result = poll.kind === 'finished' ? poll.result : { kind: 'error', reason: poll.reason, fixes: [] }
    const data = { ...labData(result), source }
    const outcome = labOutcome(result, data, ctx)
    if (selectedRepo === repo) recordLabBoot(home, outcome, ctx.now, bootMs)
    else recordOtherLabBoot(home, repo, outcome, ctx.now)
    if (result.kind === 'needs_human' || result.kind === 'vendor_choice')
      return emit('needs_human', result.reason, data, outcome.fixes)
    if (result.kind === 'lab_file_missing') return emit('lab_file_needed', outcome.reason, data, outcome.fixes)
    if (result.kind === 'cancelled') {
      if (watch.kind === 'watched') watch.end('stopped')
      return emit('ok', outcome.reason, data, outcome.fixes)
    }
    if (result.kind === 'failed' || result.kind === 'error') {
      if (watch.kind === 'watched') watch.end('failed')
      if (!flags.json)
        for (const entry of data.logs)
          for (const line of entry.lines) ctx.err(`  ${entry.name}: ${line}`)
      return emit('lab_boot_failed', outcome.reason, data, outcome.remediation)
    }
    const vendors = result.vendors.filter(v => v.untested.length === 0).map(v => ` ${v.note}.`).join('') + notCoveredNote(result.vendors)
    const routes = result.vendors.flatMap(v => v.routes)
    const routed = routes.length ? ` Routed inside the lab: ${routes.join(', ')}.` : ''
    const still = standing === null
      ? ''
      : ' It still runs as the last boot left it, so nothing was started; to start it again anyway, add `--force`.'
    const learned = databaseNote(result.database) + buildHostsNote(result.buildHosts)
    const older = standing === null ? olderFiles(ctx, home, repo) : null
    const changed = older === null ? '' : ` ${older} \`${LAB_BOOT}\` starts it with the changes.`
    const notes = `${changed}${still}${openHereText(result)}${vendors}${routed}${learned}`
    return emit('ok', `The lab is healthy and Kovo reaches it at ${data.origin}.${notes}`, data, [
      ...(older === null ? [] : [remediation('Boot the lab with the changed files', LAB_BOOT)]), remediation('Continue setup'),
    ], labWarnings(result))
  }))
}

/** Stop the lab of one app and keep it: only somebody who starts it brings it back. */
export async function cmdLabStop(caller, flags, overrides = {}) {
  return onboardingCommand(caller, flags, 'lab stop', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(caller)
    const lab = await resolveLabRepo(caller, home, { repo: flags['app-folder'] }, deps, loadSetupState(home, caller.now()))
    const { repo } = lab
    const ctx = { ...caller, takesDown: repo }
    const emit = labCommandEmit(plainEmit, lab, { command: 'stop', flags, positionals: [], folderFlag: '--app-folder' })
    const project = labProjectName(repo)
    const lost = lostByStop(readLabRecord(home, project))
    if (lost.length > 0) ctx.err(`Stopping the lab of ${repo} loses ${lost.join(' and ')}.`)
    const { result, offAgain, warnings } = await leavingMachineAsFound(ctx, home, async () => {
      if (wasStarted(home, project)) markStoppedByUser(home, project)
      const stop = await restLab(ctx, deps.labEngine(ctx, home), home, project, { stopped: 'The lab was stopped with `kovo lab stop`.' })
      // Its first boot was under way, and may have got further meanwhile.
      if (stop.kind === 'stopped') markStoppedByUser(home, project)
      await dropEndedStarts(ctx, home, project)
      return stop
    })
    if (result.kind === 'failed') {
      const retry = [remediation('Retry stopping the lab', kovoCommand(['lab', 'stop', '--app-folder', repo, '--json'], ctx))]
      const message = `Kovo could not stop the lab: ${redactText(result.reason).replace(/\.$/, '')}.${offAgain}`
      return emit('error', message, { lab: { kind: 'failed' } }, retry, warnings)
    }
    dropQuestion(ctx, home, repo)
    const plan = planOf(ctx, home, repo)
    const stays = plan.kind === 'left_alone' && plan.byUser ? ' Nothing starts it by itself. `kovo lab boot --json` starts it again.' : ''
    const message = result.kind === 'stopped'
      ? `Stopped the lab. ${keptText(lost)}${stays}`
      : `No lab was running for this app.${stays}`
    return emit('ok', `${message}${offAgain}`, { lab: { kind: result.kind } }, [], warnings)
  })
}

/**
 * The sessions at the app ended with the lab's data. When Kovo's server does not run, or refuses, the next start of the lab sees to it.
 * @param {string | null} projectId the Kovo project of the lab, null when nothing here names it any more
 * @returns {Promise<string>} what to tell the user
 */
async function endSessions(ctx, home, deps, project, projectId) {
  if (projectId === null || !(await deps.checkHealth(ctx, localConnection(ctx, home))).ok) return ''
  const forgot = await forgetEndedSessions(deps.labRpc(ctx, home, deps), home, project, projectId)
  if (forgot.kind === 'failed') {
    appendSetupLog(home, `lab_down sessions=kept reason=${JSON.stringify(redactText(forgot.reason))}`)
    return ''
  }
  if (forgot.sessions === 0) return ''
  return ' The sessions of its test accounts went with its data, so Kovo signs in again after the next boot. The accounts stay.'
}

export async function cmdLabDown(caller, flags, overrides = {}) {
  return onboardingCommand(caller, flags, 'lab down', async plainEmit => {
    const deps = { ...setupDeps, ...overrides }
    const home = resolveHome(caller)
    const state = loadSetupState(home, caller.now())
    const lab = await resolveLabRepo(caller, home, flags, deps, state)
    const { repo } = lab
    const ctx = { ...caller, takesDown: repo }
    const emit = labCommandEmit(plainEmit, lab, { command: 'down', flags, positionals: [], folderFlag: '--repo' })
    const project = labProjectName(repo)
    const retry = [remediation('Retry removing the lab', flags.purge ? 'kovo lab down --purge --json' : 'kovo lab down --json')]
    // Or a part of it would be gone before the removal comes to that file.
    const unread = unreadableJob(home, labJobName(repo)) ?? unreadableLab(home, project)
    if (unread !== null) throw unreadError(unread)
    // First, so that nothing starts it once its job has ended, whatever the removal does.
    clearStoppedByDown(home, project)
    // A boot or restore under way holds the lab (its background job): stop it before removing what it is using.
    const stop = await deps.stopLabJob(home, repo)
    if (stop.kind === 'failed') return emit('error', stop.reason, {}, retry)
    // Removing the lab deletes its record.
    const projectId = readLabRecord(home, project)?.projectId ?? labProjectId(state, repo)
    let sessions = ''
    const { result, offAgain, warnings } = await leavingMachineAsFound(ctx, home, async () => {
      const down = await deps.labDown(deps.labEngine(ctx, home), home, project, flags.purge ? 'remove' : 'keep')
      await dropEndedStarts(ctx, home, project)
      if (down.kind === 'down') sessions = await endSessions(ctx, home, deps, project, projectId)
      return down
    })
    if (result.kind === 'failed') return emit('error', `${redactText(result.reason)}${offAgain}`, result, retry, warnings)
    markRead(ctx, home, labJobName(repo), isStop)
    dropQuestion(ctx, home, repo)
    const stopped =
      stop.kind === 'stopped'
        ? `Stopped the lab ${stop.task === 'lab_boot' ? 'boot' : 'restore'} that was under way (it was ${stop.was}). `
        : ''
    const removed = result.removed.length
      ? `Removed the lab (${result.removed.join(', ')}).`
      : stopped === '' ? 'No lab was running for this app.' : 'It had started no lab containers yet.'
    const message = `${stopped}${removed}${sessions}${offAgain}`
    if (!flags.purge) return emit('ok', message, result, [], warnings)
    // The keys of the Clerk development app Kovo created for the lab (`lab-clerk.mjs`); a plain down keeps them for reuse.
    const purged = purgeLabClerk(home, project)
      ? ' Deleted the keys of the Clerk development app Kovo created for this lab (the unclaimed app stays at Clerk, unused).'
      : ''
    return emit('ok', `${message}${purged}`, result, [], warnings)
  })
}
