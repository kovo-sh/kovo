// Who runs a root command line of Kovo, and how: the coding agent once the user has agreed (only `pkexec`, and only where its
// password box appears on the screen the user looks at), or the user in a terminal (`sudo`, `doas`, `su`). In doubt it is the
// user. Kovo itself never runs one. Effects go through the injected `ctx`.
import { isRemoteSession } from '../openrouter-auth.mjs'
import { containerMarker, idNamespace } from './linux-container.mjs'
import { hasCommand, identity, readOrNull, run, shQuote } from './linux-host.mjs'
import { insideWsl2 } from './wsl-guest.mjs'

/**
 * @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {{ how: string, command: (line: string) => string }} TerminalRunner `how`: where to run it and which password it asks for
 * @typedef {({ kind: 'password_box', terminal: TerminalRunner } | { kind: 'terminal', why: string }) & TerminalRunner} RootRunner
 *   `terminal`: the way that is left when the box fails; `why`: why Kovo does not count on a box here
 * @typedef {{ kind: 'agent_after_yes', command: string, ifItFails: { command: string } }
 *   | { kind: 'user_in_terminal', command: string, why: string }} AdminLine what the agent reads: it starts
 *   `command` itself after the user's yes, or hands it over and never runs it. `ifItFails` is always the user's line. The
 *   words around it say how to run each.
 */

/** The environment variable each terminal multiplexer sets. Its window can be open on any computer, whatever else is set. */
const MULTIPLEXERS = Object.freeze({ TMUX: 'tmux', STY: 'screen', ZELLIJ: 'zellij' })
/** VS Code and its forks set it only when the editor's window is on another system (extHostExtensionService.ts: `remote.isRemote`). */
const REMOTE_EDITOR = 'VSCODE_IPC_HOOK_CLI'
/** systemd writes it inside every container it starts in. */
const SYSTEMD_CONTAINER = '/run/systemd/container'
/** What logind has to say about the login session: someone uses it now, at a screen of this computer. */
const AT_THE_SCREEN = Object.freeze({ Remote: 'no', Active: 'yes', LockedHint: 'no', IdleHint: 'no' })

/** @param {RuntimeCtx} ctx @returns {string | null} what in the environment says that the user may look at another screen */
function anotherScreen({ env }) {
  if (isRemoteSession(env)) return 'this is an ssh session'
  const multiplexer = Object.entries(MULTIPLEXERS).find(([name]) => env[name]?.trim())?.[1]
  if (multiplexer !== undefined) return `this runs in ${multiplexer}, which can be open on another computer`
  if (env[REMOTE_EDITOR]?.trim()) return 'the window of the editor is on another system'
  const display = env.DISPLAY?.trim() ?? ''
  // X(7): `host:number`; without a host (or with `unix`) it is this computer. `ssh -X` gives `localhost:10.0`.
  if (display !== '' && !/^(unix)?:/.test(display)) return 'its windows open on another computer'
  if (display === '' && !env.WAYLAND_DISPLAY?.trim()) return 'there is no desktop here'
  return null
}

/** @param {RuntimeCtx} ctx @returns {Promise<string | null>} why no program started here can ask this computer's desktop */
async function closedOff(ctx) {
  if (await insideWsl2(ctx)) return 'this is WSL'
  const inContainer = (await idNamespace(ctx)).kind === 'some_ids' || (await containerMarker(ctx)) !== undefined ||
    (await readOrNull(ctx, SYSTEMD_CONTAINER)) !== null
  if (inContainer) return 'this runs inside a container'
  // proc_pid_status(5): with it no program gains rights, so pkexec cannot work. The sandboxes of coding agents set it.
  if (/^NoNewPrivs:\s*1$/m.test((await readOrNull(ctx, '/proc/self/status')) ?? '')) return 'programs started here cannot become root'
  return null
}

/**
 * The login session polkit counts this process to: the one of its cgroup, else the user's graphical one, which logind calls
 * their `Display` (a terminal that the user's systemd started is in no session of its own). Null when there is none.
 * @param {RuntimeCtx} ctx @returns {Promise<string | null>}
 */
async function polkitSession(ctx) {
  const own = /\/session-([^/]+)\.scope(?:\/|$)/m.exec((await readOrNull(ctx, '/proc/self/cgroup')) ?? '')?.[1]
  if (own !== undefined) return own
  const { uid } = await identity(ctx)
  const display = await run(ctx, 'loginctl', ['show-user', uid, '--property=Display', '--value'])
  return (display.code === 0 && display.stdout.trim()) || null
}

/**
 * Does someone use this session now, at a screen of this computer? Not over the network, not locked or left alone, and not
 * behind the session of another person. @param {RuntimeCtx} ctx @param {string} session
 */
async function atTheScreen(ctx, session) {
  const names = [...Object.keys(AT_THE_SCREEN), 'Seat']
  const shown = await run(ctx, 'loginctl', ['show-session', session, ...names.map(name => `--property=${name}`)])
  if (shown.code !== 0) return false
  const said = Object.fromEntries(shown.stdout.split('\n').map(line => line.trim().split('=')))
  return Boolean(said.Seat) && Object.entries(AT_THE_SCREEN).every(([name, value]) => said[name] === value)
}

/**
 * Is a password box registered for this session? The desktop's polkit agent draws it (GNOME Shell itself, KDE's
 * polkit-kde-authentication-agent-1, or the one another desktop starts), and it registers with polkit for the user's session.
 * polkit has no call that lists the agents, but it takes only one per session: it refuses a second one, and that refusal is the
 * answer. Without an agent it takes this one, and forgets it as soon as busctl ends, a moment later. DISPLAY alone says
 * nothing: WSL and `ssh -X` set it too, and there no agent is registered.
 * @param {RuntimeCtx} ctx @param {string} session
 */
async function boxRegistered(ctx, session) {
  const second = await run(ctx, 'busctl', [
    '--system', 'call', 'org.freedesktop.PolicyKit1', '/org/freedesktop/PolicyKit1/Authority',
    'org.freedesktop.PolicyKit1.Authority', 'RegisterAuthenticationAgent', '(sa{sv})ss',
    'unix-session', '1', 'session-id', 's', session, 'C', '/sh/kovo/AgentCheck',
  ])
  return second.code !== 0 && second.stderr.includes('authentication agent already exists')
}

/** @param {RuntimeCtx} ctx @returns {Promise<string | null>} why pkexec's box may not appear before the user; null: it does */
async function noPasswordBox(ctx) {
  const elsewhere = anotherScreen(ctx) ?? (await closedOff(ctx))
  if (elsewhere !== null) return elsewhere
  if (!(await hasCommand(ctx, 'pkexec'))) return 'pkexec is not installed'
  const session = await polkitSession(ctx)
  if (session === null || !(await atTheScreen(ctx, session))) {
    return 'Kovo cannot see anyone at this desktop now (locked, idle or remote?)'
  }
  return (await boxRegistered(ctx, session)) ? null : 'this desktop has no password box that Kovo can reach'
}

/**
 * How the user runs one command line as root in a terminal: sudo or doas when it is installed, else `su` (stock Debian has no
 * sudo; Alpine has doas, and its root account may have no password for `su`). A coding agent never runs these.
 * @param {Pick<RuntimeCtx, 'exec' | 'env'>} ctx @returns {Promise<TerminalRunner>}
 */
export async function terminalRunner(ctx) {
  for (const name of ['sudo', 'doas']) {
    if (!(await hasCommand(ctx, name))) continue
    return {
      how: `in a terminal; ${name} asks for your own password, and if you may not use ${name}, an administrator of this computer can run it`,
      command: line => `${name} ${line}`,
    }
  }
  return {
    how: 'in a terminal; it asks for the root password, and an administrator of this computer can also run it',
    command: line => `su - -c ${shQuote(line)}`,
  }
}

/**
 * How one of Kovo's two root scripts is run: pkexec where its password box appears before the user, else
 * {@link terminalRunner}. Every other root command that Kovo names is for a terminal.
 * @param {RuntimeCtx} ctx @returns {Promise<RootRunner>}
 */
export async function rootRunner(ctx) {
  const terminal = await terminalRunner(ctx)
  const why = await noPasswordBox(ctx)
  if (why !== null) return { kind: 'terminal', why, ...terminal }
  return {
    kind: 'password_box',
    how: "with one password dialog, which asks for an administrator's password and then makes only the listed system changes; type it in a terminal",
    command: line => `pkexec ${line}`,
    terminal,
  }
}

/**
 * One of Kovo's two root script lines with who runs it: `command` and `how` for the words to the user, `note` what these words
 * add for a line the agent starts (else empty), and `adminLine` the same as data for the agent.
 * @param {RuntimeCtx} ctx @param {string} line
 * @returns {Promise<{ command: string, how: string, note: string, adminLine: AdminLine }>}
 */
export async function rootLine(ctx, line) {
  const root = await rootRunner(ctx)
  const [command, how] = [root.command(line), root.how]
  switch (root.kind) {
    case 'password_box': {
      const ifItFails = { command: root.terminal.command(line) }
      const note = ' A coding agent starts this line for you once you have agreed to the changes. If the password box does not ' +
        `appear, or the line does not finish, run \`${ifItFails.command}\` instead (${root.terminal.how}).`
      return { command, how, note, adminLine: { kind: 'agent_after_yes', command, ifItFails } }
    }
    case 'terminal':
      return { command, how, note: '', adminLine: { kind: 'user_in_terminal', command, why: root.why } }
    default:
      throw new Error(`unhandled root runner: ${JSON.stringify(/** @type {never} */ (root))}`)
  }
}
