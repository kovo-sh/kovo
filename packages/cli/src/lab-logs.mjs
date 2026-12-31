// `kovo lab logs`: the recent log lines of the lab's own services, so the agent sees why the app failed at boot or at a
// sign-in. Services are read from the engine by the lab's compose project label, so a lab whose boot failed (nothing
// registered yet) or whose app stopped is readable too, and no other lab's container ever is. What Kovo puts into every lab
// is never shown; its Firebase sign-in service and its Supabase are shown when asked for by name, and of `kovo-ext` the requests that its
// stand-ins refused (`lab-refused-calls.mjs`).
//
// Every `.kovo/.env` value and the lab's Clerk keys are replaced before anything is printed, also where the app logged them
// URL-, HTML- or JSON-escaped; the CLI's generic redactor then covers credentials Kovo did not make up.
import { gitTopLevel } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine, labProjectName } from './lab-engine.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { CLERK_ENV, KOVO_CLERK_KEYS, personaClerk } from './lab-clerk.mjs'
import { isInEveryLab, isVendorCopy } from './lab-helpers.mjs'
import { ANSI_ESCAPES, LAB_BOOT_LOG_TAIL_LINES, lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { labSecretsToHide } from './lab-repo-config.mjs'
import { refusedCall } from './lab-refused-calls.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { labCommandEmit, resolveLabRepo } from './lab-repo.mjs'
import { labSecretScrub } from './lab-secret-scrub.mjs'
import { wrongNames, wrongNamesText } from './lab-wrong-names.mjs'
import { resolveHome } from './rpc.mjs'
import { machineOff, machineOffText } from './sandbox-stop.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState, STEP_COMMANDS } from './setup-state.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-secret-scrub.mjs').NamedSecret} NamedSecret
 * @typedef {{ id: string, name: string, state: string }} LabContainer `name`: its compose service; `state`: the engine's
 *   own words, such as `Exited (1) 2 minutes ago`
 * @typedef {{ kind: 'read', name: string, state: string, lines: string[] }
 *   | { kind: 'unreadable', name: string, state: string, reason: string }} ServiceLog
 * @typedef {{ count: number, since: string[] }} LogRange `count`: the newest lines to show; `since`: the `docker logs` flags for
 *   the oldest moment, none when any will do
 */

/** Every value Kovo keeps for this lab. @param {string} home @param {string} repo @returns {NamedSecret[]} */
function labSecrets(home, repo) {
  const clerk = personaClerk(home, labProjectName(repo), repo)
  const from = clerk.kind === 'clerk' && clerk.devApp === 'user' ? "the app's Clerk keys" : KOVO_CLERK_KEYS
  const keys = clerk.kind === 'none' ? [] : [
    { name: CLERK_ENV.secret, value: clerk.secretKey, from },
    ...(clerk.signIn === null ? [] : [{ name: CLERK_ENV.publishable, value: clerk.signIn.publishableKey, from }]),
  ]
  return [...labSecretsToHide(repo).map(secret => ({ ...secret, from: LAB_ENV_FILE })), ...keys]
}

/** What only its name brings up: a copy of a vendor, or the container of Kovo's stand-ins. @param {string} name a service's */
export const isReadByName = name => isVendorCopy(name) || name === LAB_EXT_SERVICE

/**
 * The lab's containers, stopped ones included. Of those Kovo puts into every lab only the one of its stand-ins.
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'listed', containers: LabContainer[] } | { kind: 'failed', reason: string }>}
 */
export async function labContainers(engine, project) {
  const format = `{{.ID}} {{.Label "${SERVICE_LABEL}"}} {{.Status}}`
  const res = await engine.docker(['ps', '-a', '--no-trunc', '--filter', `label=${PROJECT_LABEL}=${project}`, '--format', format])
  if (res.code !== 0) return { kind: 'failed', reason: lastLine(res) }
  const containers = res.stdout.split(/\r?\n/).flatMap(line => {
    // A container without a service label (Kovo's build gate) has two spaces here and is none of the lab's services.
    const row = /^(\S+) (\S+) (.*)$/.exec(line.trim())
    return row === null || (isInEveryLab(row[2]) && row[2] !== LAB_EXT_SERVICE) ? [] : [{ id: row[1], name: row[2], state: row[3] }]
  })
  return { kind: 'listed', containers: containers.sort((a, b) => a.name.localeCompare(b.name)) }
}

/**
 * The lines of one output stream with the engine's timestamp of each (`docker logs --timestamps`, fixed width, so text
 * order is time order). @param {string} text @returns {{ at: string, line: string }[]}
 */
function stampedLines(text) {
  let at = ''
  return text.replace(ANSI_ESCAPES, '').split(/\r?\n/).flatMap(raw => {
    const stamped = /^(\d{4}-\d\d-\d\dT\S+) ?(.*)$/s.exec(raw)
    if (stamped !== null) at = stamped[1]
    const text = stamped === null ? raw : stamped[2]
    return text.split('\r').filter(line => line.trim() !== '').map(line => ({ at, line }))
  })
}

/**
 * @param {LabEngine} engine @param {LabContainer} container @param {LogRange} range
 * @param {(line: string) => string} scrub @param {(lines: string[]) => void} onRead gets the lines before anything in them is hidden
 * @returns {Promise<ServiceLog>}
 */
async function serviceLog(engine, { id, name, state }, { count, since }, scrub, onRead) {
  const res = await engine.docker(['logs', '--timestamps', '--tail', String(count), ...since, id], { newestLines: count })
  if (res.code !== 0) return { kind: 'unreadable', name, state, reason: redactText(scrub(lastLine(res))) }
  // An app logs requests to stdout and its crash to stderr: the two streams in the order they were written. A line that the app
  // wrote over again and again (a progress bar) is many.
  const raw = [...stampedLines(res.stdout), ...stampedLines(res.stderr)]
    .sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0))
    .slice(-count)
    .flatMap(({ line }) => (name === LAB_EXT_SERVICE ? refusedCall(line)?.line ?? [] : line))
  onRead(raw)
  return { kind: 'read', name, state, lines: raw.map(line => redactText(scrub(line))) }
}

const usage = message => new CliError(message, { exitCode: 8, hint: 'See `kovo lab --help`.' })

/**
 * What `--tail` and `--since` ask for. @param {{ tail?: string, since?: string }} flags @returns {LogRange}
 */
function logRange({ tail = String(LAB_BOOT_LOG_TAIL_LINES), since }) {
  const count = Number(tail)
  if (!/^[1-9]\d*$/.test(tail) || !Number.isSafeInteger(count)) throw usage('--tail must be a number of lines, such as 200.')
  if (since === undefined) return { count, since: [] }
  if (/^(?:\d+(?:\.\d+)?(?:ms|s|m|h))+$/.test(since)) return { count, since: ['--since', since] }
  // The engine may run in a VM with its own time zone, so a point in time is passed on in UTC.
  if (/^\d{4}-/.test(since) && !Number.isNaN(Date.parse(since))) return { count, since: ['--since', new Date(since).toISOString()] }
  throw usage('--since must be how long ago (10m, 1h30m) or a time such as 2026-01-31T09:30:00Z.')
}

/** @param {ServiceLog} log @returns {string[]} */
function shownLog(log) {
  const head = `== ${log.name} (${log.state})`
  switch (log.kind) {
    case 'read':
      return [head, ...(log.lines.length === 0 ? ['(no log lines)'] : log.lines)]
    case 'unreadable':
      return [head, `(Kovo could not read this log: ${log.reason})`]
    default:
      throw new Error(`unexpected service log ${JSON.stringify(log)}`)
  }
}

/**
 * @param {any} ctx @param {{ json?: boolean, repo?: string, tail?: string, since?: string }} flags
 * @param {{ gitTopLevel?: typeof gitTopLevel, labEngine?: typeof labEngine }} overrides
 * @param {string[]} positionals the one service to read, or none for every service of the app
 */
export async function cmdLabLogs(ctx, flags, overrides = {}, positionals = []) {
  return onboardingCommand(ctx, flags, 'lab logs', async plainEmit => {
    const deps = { gitTopLevel, labEngine, ...overrides }
    const home = resolveHome(ctx)
    const lab = await resolveLabRepo(ctx, home, flags, deps, loadSetupState(home, ctx.now()))
    const emit = labCommandEmit(plainEmit, lab, { command: 'logs', flags, positionals: positionals, folderFlag: '--repo' })
    const range = logRange(flags)
    const off = await machineOff(ctx, home)
    if (off !== null) {
      const message = `${machineOffText(off, ctx)} What the lab has logged can be read once it runs again.`
      return emit('ok', message, { logs: [] }, [remediation('Start Kovo and its lab again', STEP_COMMANDS.start)])
    }
    const engine = deps.labEngine(ctx, home)
    const listed = await labContainers(engine, labProjectName(lab.repo))
    if (listed.kind === 'failed')
      return emit('error', `Kovo could not list the lab's containers: ${listed.reason}`, {}, [remediation('Start Kovo and its sandbox', 'kovo setup')])
    const { containers } = listed
    const [service] = positionals
    const namesOf = some => [...new Set(some.map(c => c.name))].join(', ')
    const ofTheApp = containers.filter(c => !isReadByName(c.name))
    const copies = namesOf(containers.filter(c => isReadByName(c.name)))
    const more = copies === '' ? '' : ` Read one of these by its name: ${copies}.`
    if ((service === undefined ? ofTheApp : containers).length === 0)
      return emit('error', `This lab has no containers of the app, so there are no logs: it is down, or its boot failed before they were made.${more}`, {}, [
        remediation('Boot the lab; a failed boot reports its own logs', 'kovo lab boot'),
      ])
    const chosen = service === undefined ? ofTheApp : containers.filter(c => c.name === service)
    if (chosen.length === 0) throw usage(`The lab has no service "${service}". Its services: ${namesOf(containers)}.`)
    const scrub = labSecretScrub(labSecrets(home, lab.repo))
    /** @type {import('./lab-wrong-names.mjs').ReadLog[]} */
    const read = []
    const logs = await Promise.all(chosen.map(container =>
      serviceLog(engine, container, range, scrub, lines => read.push({ service: container.name, lines }))))
    const wrong = wrongNamesText(wrongNames(labProjectName(lab.repo), containers.map(c => c.name), read))
    const left = (service === undefined ? ` Kovo's own services are left out.${more}` : '') + (wrong && ` ${wrong}`)
    const what = service === LAB_EXT_SERVICE ? "requests that Kovo's stand-ins refused, from the log" : 'log lines'
    const head = `The newest ${what} of ${namesOf(chosen)}, at most ${range.count} per service (\`--tail <n>\` for more).${left}`
    return emit('ok', flags.json ? head : [head, ...logs.flatMap(shownLog)].join('\n'), { logs })
  })
}
