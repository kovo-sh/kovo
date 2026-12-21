// The final `kovo setup` "ready" envelope. Setup ends in the chat and never pushes the dashboard: no browser opens and
// no one-time sign-in link is spent. The dashboard is offered once, as optional; when the user asks for it the agent
// runs `kovo login --json` for a fresh link. Over SSH the exact `ssh -N -L ...` command also waits in
// `data.forwardCommand`.
import { readFileSync } from 'node:fs'
import { userInfo } from 'node:os'
import { BUDGET_PRESETS, LAB_DEFAULT_BUDGET_PRESET } from './live-target.mjs'
import { creditBelowCap } from './model-credit.mjs'
import { isRemoteSession } from './openrouter-auth.mjs'
import { remediation } from './setup-recovery.mjs'
import { agentDriven } from './setup-state.mjs'
import { CliError } from './util.mjs'

export const LOGIN = 'kovo login --json'
/** Setup ends in the chat: the agent sets up the test accounts and runs the first scan, starting here. */
export const FIRST_SCAN = 'kovo persona list --json'

/**
 * This machine's IPv4 default gateways, from Linux `/proc/net/route` (gateway in host byte order; Kovo's Linux
 * runtimes are little-endian x86_64/aarch64). Other systems have no such file and report none.
 * @returns {string[]}
 */
function defaultGateways() {
  let text
  try {
    text = readFileSync('/proc/net/route', 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'EACCES') return []
    throw error
  }
  return text.split('\n').slice(1).flatMap(line => {
    const [, destination, gateway] = line.trim().split(/\s+/)
    if (destination !== '00000000' || !/^[0-9A-Fa-f]{8}$/.test(gateway ?? '') || /^0+$/.test(gateway)) return []
    return [(gateway.match(/../g) ?? []).map(hex => parseInt(hex, 16)).reverse().join('.')]
  })
}

/**
 * The SSH port-forward command, built from facts this machine has. `SSH_CONNECTION` is
 * `<client-ip> <client-port> <server-ip> <server-port>`; fields 3 and 4 name the address the user dialed, unless the
 * connection came in from this machine's own default gateway: then a NAT port forward (a VM's user network, a router)
 * sits between, fields 3 and 4 are the inside address the user's computer cannot reach, and the host is a placeholder.
 * @param {Record<string, string | undefined>} env
 * @param {string} user the login user on this server
 * @param {string} port the dashboard port on this server (also the local port: sign-in only accepts that origin)
 * @param {string[]} [gateways] this machine's default gateways (read from the system when omitted)
 * @returns {{ kind: 'known', command: string, host: string }
 *   | { kind: 'behind_nat', command: string, insideHost: string }
 *   | { kind: 'unknown_host', command: string }}
 */
export function sshForwardCommand(env, user, port, gateways = defaultGateways()) {
  const fields = String(env.SSH_CONNECTION ?? '').trim().split(/\s+/)
  const forward = `ssh -N -L ${port}:127.0.0.1:${port}`
  const placeholder = `${forward} ${user}@<your-ssh-host>`
  if (fields.length !== 4 || !fields[2]) return { kind: 'unknown_host', command: placeholder }
  if (gateways.includes(fields[0].replace(/^::ffff:/i, '')))
    return { kind: 'behind_nat', command: placeholder, insideHost: fields[2] }
  const address = fields[2].includes(':') ? `[${fields[2]}]` : fields[2]
  const sshPort = fields[3] === '22' ? '' : ` -p ${fields[3]}`
  return { kind: 'known', command: `${forward}${sshPort} ${user}@${address}`, host: address }
}

/**
 * Copy-paste steps for reaching the dashboard from the user's own computer, in the order that keeps a one-time
 * link from expiring: forward first, then mint the link, then open it.
 * @param {Record<string, string | undefined>} env
 * @param {string} dashboardUrl
 * @param {string} [user]
 * @returns {{ command: string, message: string }}
 */
export function remoteDashboardSteps(env, dashboardUrl, user = userInfo().username) {
  const dashboard = new URL(dashboardUrl)
  const port = dashboard.port || (dashboard.protocol === 'https:' ? '443' : '80')
  const fwd = sshForwardCommand(env, user, port)
  const hostNote =
    fwd.kind === 'known'
      ? ` If ${fwd.host} is not the address you use to SSH in (NAT, jump host, an ~/.ssh/config alias), use your usual` +
        ' SSH host instead.'
      : fwd.kind === 'behind_nat'
        ? ` Replace <your-ssh-host> with the host (and -p port) you use to SSH in: this server is behind NAT, so its own` +
          ` address ${fwd.insideHost} is not reachable from your computer.`
        : ' Replace <your-ssh-host> with the host you use to SSH in.'
  const message =
    `This is a remote (SSH) session: the dashboard (${dashboard.origin}) runs on this server. ` +
    `(1) On YOUR OWN COMPUTER, in a new terminal, run \`${fwd.command}\` and leave it running.${hostNote} ` +
    `If port ${port} is busy on your computer, free it: sign-in only accepts the dashboard on local port ${port}. ` +
    `(2) Then ask me for a fresh one-time sign-in link (\`${LOGIN}\`); links expire in minutes. ` +
    `(3) Open that link in your own browser. Editors with remote support (VS Code Remote-SSH, Cursor, JetBrains ` +
    'Gateway) forward the port automatically; then skip step 1 and the link opens directly.'
  return { command: fwd.command, message }
}

/**
 * Who reads the ready message: the agent (`kovo setup --json`), a person whose coding agent drives setup (it goes on
 * in the chat), or a person setting up alone in the terminal (or the Windows resume window).
 * @typedef {'agent' | 'person_with_agent' | 'person'} ReadyReader
 */

/**
 * The same check the key prompt uses (`agentDriven`): "go back to your coding agent" only when an agent drives setup.
 * @param {import('./setup-windows.mjs').SetupSurface['kind']} surface
 * @param {import('./setup-state.mjs').SetupState} state @returns {ReadyReader}
 */
export function readyReader(surface, state) {
  if (surface === 'agent') return 'agent'
  return agentDriven(state) ? 'person_with_agent' : 'person'
}

/** What a person setting up without an agent does next, in their terminal. */
export const PERSON_NEXT =
  'Next, from the app\'s folder, add the test accounts (`kovo persona add --help`) and run the first scan (`kovo scan`).'

/**
 * @param {{ env: Record<string, string | undefined> }} ctx
 * @param {{ dashboardUrl: string }} ready the recorded `ready` step details
 * @param {ReadyReader} reader who reads the message
 * @param {string} [user] the login user (defaults to the OS user)
 * @returns {{ message: string, data: { remote: boolean, signInUrl: null, signInExpiresAt: null,
 *   forwardCommand: string | null }, fixes: { text: string, command: string | null }[] }}
 */
export function readyReport(ctx, ready, reader, user) {
  const firstScan = [remediation('Next: set up the test accounts, then run the first scan', FIRST_SCAN)]
  const remote = isRemoteSession(ctx.env)
  const forwardCommand = remote ? remoteDashboardSteps(ctx.env, ready.dashboardUrl, user).command : null
  const data = { remote, signInUrl: null, signInExpiresAt: null, forwardCommand }
  // Over SSH the dashboard runs on this server: the forward command (in data) comes before a sign-in link.
  const dashboard = remote
    ? `To open the dashboard, first run \`${forwardCommand}\` on your own computer, then run \`kovo login\` here and open ` +
      'its one-time sign-in link.'
    : 'To open the dashboard, run `kovo login` and open its one-time sign-in link.'
  switch (reader) {
    case 'agent':
      return {
        message: remote
          ? 'Kovo is ready. Next, set up the test accounts and run the first scan in this chat ' +
            `(start with \`${FIRST_SCAN}\`). This is a remote (SSH) session, so no browser opened: the dashboard stays ` +
            'on this server. Only if the user asks for the dashboard, give them the port-forward command in ' +
            `data.forwardCommand to run on their own computer, then a fresh \`${LOGIN}\` link.`
          : 'Kovo is ready. Next, set up the test accounts and run the first scan in this chat ' +
            `(start with \`${FIRST_SCAN}\`). No browser opened: the dashboard (${ready.dashboardUrl}) is optional. ` +
            `Only if the user asks for it, run \`${LOGIN}\` and give them its one-time sign-in link.`,
        data,
        fixes: firstScan,
      }
    case 'person_with_agent':
      return {
        message: `Kovo is ready. Go back to your coding agent: it sets up the test accounts and runs the first scan. ${dashboard}`,
        data,
        fixes: [],
      }
    case 'person':
      return { message: `Kovo is ready. ${PERSON_NEXT} ${dashboard}`, data, fixes: [] }
    default:
      throw new CliError(`Unexpected ready reader: ${String(reader)}`)
  }
}

/**
 * The ready envelope's warning when the saved key's known credit is below the first (lab) scan's default cap, so the
 * user hears it before that scan rather than when credit runs out. An unknown balance says nothing.
 * @param {import('./setup-state.mjs').SetupState} state
 * @returns {{ code: 'model_credit_below_cap', message: string }[]}
 */
export function readyCreditWarnings(state) {
  const capCredit = creditBelowCap(state, BUDGET_PRESETS[LAB_DEFAULT_BUDGET_PRESET], usd => `kovo scan --budget-usd ${usd}`)
  return capCredit.kind === 'below_cap' ? [capCredit.warning] : []
}
