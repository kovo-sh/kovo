// `kovo lab logs`: the recent log lines of the lab's own services, so the agent sees why the app failed at boot or at a
// sign-in. Services are read from the engine by the lab's compose project label, so a lab whose boot failed (nothing
// registered yet) or whose app stopped is readable too, and no other lab's container ever is. The containers Kovo itself
// adds (its fakes run the Kovo server image) are left out.
//
// Every `.kovo/.env` value and the lab's Clerk keys are replaced before anything is printed, also where the app logged them
// URL-, HTML- or JSON-escaped; the CLI's generic redactor then covers credentials Kovo did not make up.
import { gitTopLevel } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine, labProjectName } from './lab-boot.mjs'
import { CLERK_ENV, KOVO_CLERK_KEYS, personaClerk } from './lab-clerk.mjs'
import { EGRESS_SERVICE, TRUST_SERVICE } from './lab-egress.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { ANSI_ESCAPES, LAB_BOOT_LOG_TAIL_LINES, lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { readLabSecrets } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { labScopedEmit, resolveLabRepo } from './lab-repo.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ name: string, value: string, from: string }} NamedSecret
 * @typedef {{ id: string, name: string, state: string }} LabContainer `name`: its compose service; `state`: the engine's
 *   own words, such as `Exited (1) 2 minutes ago`
 * @typedef {{ kind: 'read', name: string, state: string, lines: string[] }
 *   | { kind: 'unreadable', name: string, state: string, reason: string }} ServiceLog
 */

/** Containers Kovo adds to every lab; their output is Kovo's own, never the app's. */
const KOVO_SERVICES = Object.freeze([LAB_EXT_SERVICE, EGRESS_SERVICE, TRUST_SERVICE])
/** A shorter value also occurs by chance inside other words, so it is replaced only where it stands alone. */
const SUBSTRING_VALUE_LENGTH = 8

/** HTML's named character references for the characters a secret value may hold. */
const HTML_NAMES = Object.freeze({ '&': 'amp', '<': 'lt', '>': 'gt', '"': 'quot', "'": 'apos', '=': 'equals', '/': 'sol', '+': 'plus' })

const hex = (n, width) => n.toString(16).padStart(width, '0')
/** Hex digits in either case. @param {string} digits */
const anyCase = digits => digits.replace(/[a-f]/g, d => `[${d}${d.toUpperCase()}]`)

/**
 * One character as a pattern source: itself, or written percent-encoded, as an HTML character reference or as a JSON
 * escape (an encoding applied twice included). Letters and digits are never escaped. @param {string} char
 */
function charPattern(char) {
  if (/[A-Za-z0-9]/.test(char)) return char
  const point = /** @type {number} */ (char.codePointAt(0))
  const literal = char.replace(/[\\^$.*+?()[\]{}|/-]/, '\\$&')
  const named = HTML_NAMES[char]
  const references = [`#0*${point}`, `#[xX]0*${anyCase(hex(point, 1))}`, ...(named === undefined ? [] : [named])]
  return `(?:${[
    [...Buffer.from(char)].map(byte => `%(?:25)*${anyCase(hex(byte, 2))}`).join(''),
    ...(char === ' ' ? ['\\+'] : []),
    `&(?:amp;)*(?:${references.join('|')});`,
    Array.from({ length: char.length }, (_, i) => `\\\\+u${anyCase(hex(char.charCodeAt(i), 4))}`).join(''),
    `\\\\*${literal}`,
  ].join('|')})`
}

/** One value as a pattern source. @param {string} value */
function valuePattern(value) {
  const chars = [...value].map(charPattern).join('')
  return value.length >= SUBSTRING_VALUE_LENGTH ? chars : `(?<![A-Za-z0-9])${chars}(?![A-Za-z0-9])`
}

/**
 * Replaces every secret in one log line with `[NAME from <where>]`, longest first. A value with `\n` in it (a PEM key on
 * one line) is also replaced line by line, as the app prints it. @param {NamedSecret[]} secrets
 * @returns {(line: string) => string}
 */
export function labSecretScrub(secrets) {
  const parts = secrets
    .flatMap(secret => {
      const lines = secret.value.split('\\n').filter(line => line.length >= SUBSTRING_VALUE_LENGTH)
      return [secret, ...lines.map(value => ({ ...secret, value }))]
    })
    .filter(secret => secret.value !== '')
    .sort((a, b) => b.value.length - a.value.length)
  if (parts.length === 0) return line => line
  const pattern = new RegExp(parts.map(part => `(${valuePattern(part.value)})`).join('|'), 'g')
  return line =>
    line.replace(pattern, (_match, ...groups) => {
      const { name, from } = parts[groups.findIndex(group => group !== undefined)]
      return `[${name} from ${from}]`
    })
}

/** Every value Kovo keeps for this lab. @param {string} home @param {string} repo @returns {NamedSecret[]} */
function labSecrets(home, repo) {
  const clerk = personaClerk(home, labProjectName(repo), repo)
  const from = clerk.kind === 'clerk' && clerk.devApp === 'user' ? "the app's Clerk keys" : KOVO_CLERK_KEYS
  const keys = clerk.kind === 'none' ? [] : [
    { name: CLERK_ENV.secret, value: clerk.secretKey, from },
    ...(clerk.signIn === null ? [] : [{ name: CLERK_ENV.publishable, value: clerk.signIn.publishableKey, from }]),
  ]
  return [...readLabSecrets(repo).map(secret => ({ ...secret, from: LAB_ENV_FILE })), ...keys]
}

/**
 * The lab's containers, stopped ones included, without Kovo's own. @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'listed', containers: LabContainer[] } | { kind: 'failed', reason: string }>}
 */
async function labContainers(engine, project) {
  const format = `{{.ID}} {{.Label "${SERVICE_LABEL}"}} {{.Status}}`
  const res = await engine.docker(['ps', '-a', '--no-trunc', '--filter', `label=${PROJECT_LABEL}=${project}`, '--format', format])
  if (res.code !== 0) return { kind: 'failed', reason: lastLine(res) }
  const containers = res.stdout.split(/\r?\n/).flatMap(line => {
    // A container without a service label (Kovo's build gate) has two spaces here and is none of the lab's services.
    const row = /^(\S+) (\S+) (.*)$/.exec(line.trim())
    return row === null || KOVO_SERVICES.includes(row[2]) ? [] : [{ id: row[1], name: row[2], state: row[3] }]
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
 * @param {LabEngine} engine @param {LabContainer} container @param {string[]} range `docker logs` flags
 * @param {(line: string) => string} scrub @returns {Promise<ServiceLog>}
 */
async function serviceLog(engine, { id, name, state }, range, scrub) {
  const res = await engine.docker(['logs', '--timestamps', ...range, id])
  if (res.code !== 0) return { kind: 'unreadable', name, state, reason: redactText(scrub(lastLine(res))) }
  // An app logs requests to stdout and its crash to stderr: the two streams in the order they were written.
  const lines = [...stampedLines(res.stdout), ...stampedLines(res.stderr)]
    .sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0))
    .map(({ line }) => redactText(scrub(line)))
  return { kind: 'read', name, state, lines }
}

const usage = message => new CliError(message, { exitCode: 8, hint: 'See `kovo lab --help`.' })

/** The `docker logs` flags of `--tail` and `--since`. @param {{ tail?: string, since?: string }} flags @returns {string[]} */
function logRange({ tail = String(LAB_BOOT_LOG_TAIL_LINES), since }) {
  if (!/^[1-9]\d*$/.test(tail)) throw usage('--tail must be a number of lines, such as 200.')
  if (since === undefined) return ['--tail', tail]
  if (/^(?:\d+(?:\.\d+)?(?:ms|s|m|h))+$/.test(since)) return ['--tail', tail, '--since', since]
  // The engine may run in a VM with its own time zone, so a point in time is passed on in UTC.
  if (/^\d{4}-/.test(since) && !Number.isNaN(Date.parse(since))) return ['--tail', tail, '--since', new Date(since).toISOString()]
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
 * @param {string[]} positionals the one service to read, or none for every service
 */
export async function cmdLabLogs(ctx, flags, overrides = {}, positionals = []) {
  return onboardingCommand(ctx, flags, 'lab logs', async plainEmit => {
    const deps = { gitTopLevel, labEngine, ...overrides }
    const home = resolveHome(ctx)
    const lab = await resolveLabRepo(ctx, flags, deps, loadSetupState(home, ctx.now()))
    const emit = labScopedEmit(plainEmit, lab)
    const range = logRange(flags)
    const engine = deps.labEngine(ctx, home)
    const listed = await labContainers(engine, labProjectName(lab.repo))
    if (listed.kind === 'failed')
      return emit('error', `Kovo could not list the lab's containers: ${listed.reason}`, {}, [remediation('Start Kovo and its sandbox', 'kovo setup')])
    const { containers } = listed
    if (containers.length === 0)
      return emit('error', 'This lab has no containers, so there are no logs: it is down, or its boot failed before anything started.', {}, [
        remediation('Boot the lab; a failed boot reports its own logs', 'kovo lab boot'),
      ])
    const [service] = positionals
    const chosen = service === undefined ? containers : containers.filter(c => c.name === service)
    const names = [...new Set(containers.map(c => c.name))].join(', ')
    if (chosen.length === 0) throw usage(`The lab has no service "${service}". Its services: ${names}.`)
    const scrub = labSecretScrub(labSecrets(home, lab.repo))
    const logs = await Promise.all(chosen.map(container => serviceLog(engine, container, range, scrub)))
    const head = `The newest log lines of ${service ?? names}, at most ${range[1]} per service (\`--tail <n>\` for more). Kovo's own services are left out.`
    return emit('ok', flags.json ? head : [head, ...logs.flatMap(shownLog)].join('\n'), { logs })
  })
}
