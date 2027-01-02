// The chat Kovo was installed from, and the way back to it after Windows restarted. `AGENTS` has one entry for each agent;
// nothing else in Kovo knows one agent from another, and an agent that is not in it is `OTHER_AGENT`.
//
// The ids, folders and programs come from the environment of the agent's command, which also holds secrets: only the variables
// an entry names are read, each is kept only in its exact form, and `resume.ps1` gets them as arguments of a program, never
// as text of a command line.
import { win32 } from 'node:path'

/**
 * @typedef {{ agent: string, id: string | null, folder: string | null, program: string | null, home: string | null,
 *   since: string }} AgentChat the chat of a `kovo setup --json` call: `id` is null when it cannot be opened again, `program`
 *   is the agent's program that ran, `home` its settings folder when one was set
 * @typedef {{ kind: 'link', link: string }
 *   | { kind: 'program', file: string, arguments: string[], folder: string, env: Record<string, string> }} ChatStart
 * @typedef {{ ask: string, start: ChatStart }} ChatStep one press of Enter: what it does, as the user reads it before
 * @typedef {{ since: string, tell: string, steps: ChatStep[] }} WayBack `steps` is empty when Kovo has no safe way to open
 *   the chat; `tell` says how the user does it
 * @typedef {{ appFolder: string | null, profile: string, path: string, running: boolean,
 *   realPath: (path: string) => string | null }} Place this computer: the chosen app, the user's folder, PATH, whether Kovo runs,
 *   and where a path really leads (null: nothing is there)
 * @typedef {{ agent: string, name: string, runs: (env: Record<string, string | undefined>) => boolean, id: string,
 *   home: string | null, program: string | null, steps: (chat: AgentChat & { id: string }, place: Place) => ChatStep[] }} Agent
 *   `id`, `home` and `program` name the variables that hold them
 */

/** What the user writes to an agent that Kovo cannot give a message. */
export const GO_ON = 'continue the Kovo setup'
const OR_CLOSE = 'Or close this window.'

const CHAT_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i

/** `value` when it is a full path on a drive of this computer that shows as it is, else null. */
function plainPath(value) {
  if (typeof value !== 'string' || !/^[a-z]:[\\/]/i.test(value)) return null
  if (/[<>:"|?*\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value.slice(2)) || value.split(/[\\/]/).includes('..')) return null
  return win32.normalize(value)
}

/** The first message of a chat whose program takes one. */
const firstMessage = place => `${place.running ? 'Kovo is running' : 'Windows has restarted'}. C${GO_ON.slice(1)}.`

const holds = (folder, path) => {
  const rest = win32.relative(folder, path)
  return rest === '' || (rest !== '..' && !rest.startsWith('..\\') && !win32.isAbsolute(rest))
}

/** Whether `path`, or where it leads, is in the app: nothing there may choose what Kovo starts. */
function inApp(chat, place, path) {
  // An agent that ran in the user's own folder (or above it) was not in an app's folder.
  const ran = chat.folder !== null && !holds(chat.folder, place.profile) ? chat.folder : null
  const apps = [place.appFolder, ran].filter(folder => folder !== null).flatMap(folder => [folder, place.realPath(folder) ?? folder])
  return [path, place.realPath(path) ?? path].some(at => apps.some(app => holds(app, at)))
}

/** The agent's program: the one that ran, else the first on PATH; never one in the app. @returns {string | null} */
function programFile(chat, place, names) {
  const ran = chat.program !== null && names.includes(win32.basename(chat.program).toLowerCase()) ? [chat.program] : []
  const folders = place.path.split(';').map(entry => plainPath(entry.trim().replace(/^"(.*)"$/, '$1'))).filter(entry => entry !== null)
  const found = [...ran, ...folders.flatMap(folder => names.map(name => win32.join(folder, name)))]
  return found.find(file => place.realPath(file) !== null && !inApp(chat, place, file)) ?? null
}

/** Reopen a chat in a new terminal window. */
function inTerminal(chat, place, { name, home, names, folder, args }) {
  const file = programFile(chat, place, names)
  if (file === null || folder === null || place.realPath(folder) === null) return []
  // Settings in the app's folder could name other programs to start.
  if (chat.home !== null && inApp(chat, place, chat.home)) return []
  const env = chat.home === null ? {} : { [home]: chat.home }
  const ask = `Press Enter to go back to your chat in ${name}. ${OR_CLOSE}`
  return [{ ask, start: { kind: 'program', file, arguments: args, folder, env } }]
}

/**
 * The folder Claude Code keeps the chat under, which can be above the one its command ran in: it saves a chat in
 * `projects/<folder with - for every other sign>/<id>.jsonl` (https://code.claude.com/docs/en/sessions.md). Null: not found.
 */
function claudeFolder(chat, place) {
  const projects = win32.join(chat.home ?? win32.join(place.profile, '.claude'), 'projects')
  for (let folder = chat.folder; folder !== null; folder = win32.dirname(folder) === folder ? null : win32.dirname(folder)) {
    const saved = win32.join(projects, folder.replace(/[^a-zA-Z0-9]/g, '-'), `${chat.id}.jsonl`)
    if (place.realPath(saved) !== null) return folder
  }
  return null
}

/**
 * Claude Code in an editor: the link finds a chat only in the folder the editor shows and starts a new chat otherwise
 * (https://code.claude.com/docs/en/vs-code-settings.md), so the folder is opened first, and the user says when it is there.
 * @param {string} editor @param {string} scheme the editor's own links @param {string} extensions its folder of extensions
 * @returns {Omit<Agent, 'agent'>}
 */
const claudeInEditor = (editor, scheme, extensions) => ({
  ...CLAUDE,
  name: editor,
  // The extension brings its own Claude Code, so the program that ran is in the editor's folder of extensions.
  runs: env => fromClaude(env, 'claude-vscode') && win32.normalize(env.CLAUDE_CODE_EXECPATH ?? '').toLowerCase().includes(extensions),
  steps: (chat, place) => {
    const folder = claudeFolder(chat, place)
    if (folder === null || place.realPath(folder) === null) return []
    const [drive, ...names] = folder.split('\\').filter(part => part !== '')
    const message = encodeURIComponent(firstMessage(place))
    return [
      {
        ask: `Press Enter to open ${folder} in ${editor}, where your chat is. ${OR_CLOSE}`,
        start: { kind: 'link', link: `${scheme}://file/${[drive, ...names.map(encodeURIComponent)].join('/')}/` },
      },
      {
        ask: `Once ${editor} shows this folder, press Enter here to go to your chat. There, send the message in the box, or write: ` +
          `${GO_ON}.`,
        start: { kind: 'link', link: `${scheme}://anthropic.claude-code/open?session=${chat.id}&prompt=${message}` },
      },
    ]
  },
})

const CLAUDE = { id: 'CLAUDE_CODE_SESSION_ID', home: 'CLAUDE_CONFIG_DIR', program: 'CLAUDE_CODE_EXECPATH' }
const fromClaude = (env, entrypoint) => Boolean(env.CLAUDE_CODE_SESSION_ID) && env.CLAUDE_CODE_ENTRYPOINT === entrypoint
const CODEX = { id: 'CODEX_THREAD_ID', home: 'CODEX_HOME', program: null }
/** Codex names the program it runs in here; its terminal program sets nothing. */
const codexHost = env => (env.CODEX_THREAD_ID ? (env.CODEX_INTERNAL_ORIGINATOR_OVERRIDE ?? 'terminal') : null)
const noWay = () => []

/** @type {readonly Agent[]} */
export const AGENTS = Object.freeze([
  {
    ...CLAUDE,
    agent: 'claude-terminal',
    name: 'Claude Code',
    runs: env => fromClaude(env, 'cli'),
    // https://code.claude.com/docs/en/sessions.md#resume-by-session-id-or-name
    steps: (chat, place) =>
      inTerminal(chat, place, {
        name: 'Claude Code',
        home: CLAUDE.home,
        names: ['claude.exe', 'claude.cmd'],
        folder: claudeFolder(chat, place) ?? chat.folder,
        args: ['--resume', chat.id, firstMessage(place)],
      }),
  },
  { agent: 'claude-vscode', ...claudeInEditor('VS Code', 'vscode', '\\.vscode\\extensions\\') },
  { agent: 'claude-cursor', ...claudeInEditor('Cursor', 'cursor', '\\.cursor\\extensions\\') },
  // No documented way opens a chat of the app itself; `claude://resume` makes a second copy of it.
  { ...CLAUDE, agent: 'claude-desktop', name: 'the Claude app', runs: env => fromClaude(env, 'claude-desktop'), steps: noWay },
  {
    ...CODEX,
    agent: 'codex-terminal',
    name: 'Codex',
    runs: env => codexHost(env) === 'terminal',
    // `codex resume --help`: [SESSION_ID] [PROMPT]
    steps: (chat, place) =>
      inTerminal(chat, place, {
        name: 'Codex',
        home: CODEX.home,
        names: ['codex.exe', 'codex.cmd'],
        folder: chat.folder,
        args: ['resume', chat.id, firstMessage(place)],
      }),
  },
  {
    ...CODEX,
    agent: 'codex-app',
    name: 'the Codex app',
    runs: env => codexHost(env) === 'Codex Desktop',
    // https://learn.chatgpt.com/docs/reference/commands: the link of a chat takes no message.
    steps: chat => [
      {
        ask: `Press Enter to go back to your chat in the Codex app, and write there: ${GO_ON}. ${OR_CLOSE}`,
        start: { kind: 'link', link: `codex://threads/${chat.id}` },
      },
    ],
  },
  { ...CODEX, agent: 'codex-editor', name: 'Codex in your editor', runs: env => codexHost(env) === 'codex_vscode', steps: noWay },
  // Cursor says that its agent runs a command (https://cursor.com/docs/agent/tools/terminal), but not in which chat.
  { agent: 'cursor', name: 'Cursor', runs: env => Boolean(env.CURSOR_AGENT), id: '', home: null, program: null, steps: noWay },
])

/** @type {Agent} */
const OTHER_AGENT = { agent: 'other', name: 'your coding agent', runs: () => false, id: '', home: null, program: null, steps: noWay }

/**
 * The chat that runs this command. One agent can start another, and then both show in the environment: which one the user
 * talks to is not known, so it is `other`, like an agent that is not in the table.
 * @param {Record<string, string | undefined>} env @param {string} cwd @param {number} nowMs @returns {AgentChat}
 */
export function chatOf(env, cwd, nowMs) {
  const running = AGENTS.filter(agent => agent.runs(env))
  const agent = running.length === 1 ? running[0] : OTHER_AGENT
  const read = name => (name === null ? undefined : env[name] || undefined)
  const id = read(agent.id)
  const home = plainPath(read(agent.home))
  // Without its settings folder the agent would not find the chat.
  const usable = id !== undefined && CHAT_ID.test(id) && (read(agent.home) === undefined || home !== null)
  return {
    agent: agent.agent,
    id: usable ? id : null,
    folder: plainPath(cwd),
    program: plainPath(read(agent.program)),
    home,
    since: new Date(nowMs).toISOString(),
  }
}

/** Whether a record in the setup state is one {@link chatOf} makes. An unknown agent is one of a newer Kovo. */
export function validChat(chat) {
  if (chat === null || typeof chat !== 'object' || Object.keys(chat).sort().join() !== 'agent,folder,home,id,program,since') return false
  const paths = [chat.folder, chat.program, chat.home].every(path => path === null || plainPath(path) === path)
  return paths && typeof chat.agent === 'string' && typeof chat.since === 'string' && (chat.id === null || CHAT_ID.test(chat.id))
}

/** @param {AgentChat} chat of the time before Windows restarted @param {Place} place @returns {WayBack} */
export function wayBack(chat, place) {
  const { name, steps } = AGENTS.find(agent => agent.agent === chat.agent) ?? OTHER_AGENT
  const { id } = chat
  return {
    since: chat.since,
    tell: `Open ${name}${chat.folder === null ? '' : ` in ${chat.folder}`} and write: ${GO_ON}`,
    steps: id === null ? [] : steps({ ...chat, id }, place),
  }
}
