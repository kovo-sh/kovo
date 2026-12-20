// The final `kovo setup` "ready" envelope. Setup ends in the chat and never pushes the dashboard: no browser opens and
// no one-time sign-in link is spent. The dashboard is offered once, as optional; when the user asks for it the agent
// runs `kovo login --json` for a fresh link. Over SSH the exact `ssh -N -L ...` command also waits in
// `data.forwardCommand`.
import { userInfo } from 'node:os'
import { isRemoteSession } from './openrouter-auth.mjs'
import { remediation } from './setup-recovery.mjs'

export const LOGIN = 'kovo login --json'
/** Setup ends in the chat: the agent sets up the test accounts and runs the first scan, starting here. */
export const FIRST_SCAN = 'kovo persona list --json'

/**
 * The SSH port-forward command, built from facts this machine has. `SSH_CONNECTION` is
 * `<client-ip> <client-port> <server-ip> <server-port>`; fields 3 and 4 name the address the user dialed.
 * @param {Record<string, string | undefined>} env
 * @param {string} user the login user on this server
 * @param {string} port the dashboard port on this server (also the local port: sign-in only accepts that origin)
 * @returns {{ kind: 'known', command: string, host: string }
 *   | { kind: 'unknown_host', command: string }}
 */
export function sshForwardCommand(env, user, port) {
  const fields = String(env.SSH_CONNECTION ?? '').trim().split(/\s+/)
  const forward = `ssh -N -L ${port}:127.0.0.1:${port}`
  if (fields.length !== 4 || !fields[2]) return { kind: 'unknown_host', command: `${forward} ${user}@<your-ssh-host>` }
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
  const hostNote = fwd.kind === 'known'
    ? ` If ${fwd.host} is not the address you use to SSH in (NAT, jump host, an ~/.ssh/config alias), use your usual` +
      ' SSH host instead.'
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
 * @param {{ env: Record<string, string | undefined> }} ctx
 * @param {{ dashboardUrl: string }} ready the recorded `ready` step details
 * @param {import('./setup-windows.mjs').SetupSurface['kind']} surface who reads the message: an agent, or a person
 *   (their terminal, or the "Kovo setup" window after a Windows restart)
 * @param {string} [user] the login user (defaults to the OS user)
 * @returns {{ message: string, data: { remote: boolean, signInUrl: null, signInExpiresAt: null,
 *   forwardCommand: string | null }, fixes: { text: string, command: string | null }[] }}
 */
export function readyReport(ctx, ready, surface, user) {
  const firstScan = [remediation('Next: set up the test accounts, then run the first scan', FIRST_SCAN)]
  if (isRemoteSession(ctx.env)) {
    const steps = remoteDashboardSteps(ctx.env, ready.dashboardUrl, user)
    return {
      message:
        'Kovo is ready. Next, set up the test accounts and run the first scan in this chat ' +
        `(start with \`${FIRST_SCAN}\`). This is a remote (SSH) session, so no browser opened: the dashboard stays ` +
        'on this server. Only if the user asks for the dashboard, give them the port-forward command in ' +
        `data.forwardCommand to run on their own computer, then a fresh \`${LOGIN}\` link.`,
      data: { remote: true, signInUrl: null, signInExpiresAt: null, forwardCommand: steps.command },
      fixes: firstScan,
    }
  }
  const data = { remote: false, signInUrl: null, signInExpiresAt: null, forwardCommand: null }
  if (surface !== 'agent')
    return {
      message:
        'Kovo is ready. Go back to your coding agent: it sets up the test accounts and runs the first scan. ' +
        'To open the dashboard, run `kovo login` and open its one-time sign-in link.',
      data,
      fixes: [],
    }
  return {
    message:
      'Kovo is ready. Next, set up the test accounts and run the first scan in this chat ' +
      `(start with \`${FIRST_SCAN}\`). No browser opened: the dashboard (${ready.dashboardUrl}) is optional. Only if ` +
      `the user asks for it, run \`${LOGIN}\` and give them its one-time sign-in link.`,
    data,
    fixes: firstScan,
  }
}
