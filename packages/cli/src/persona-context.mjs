// What every `kovo persona` command starts from: its usage errors and human output, the server connection, the project it
// acts on (and that project's lab), and the persona it names.
import { AGENT_EXIT_CODES } from './agent-envelope.mjs'
import { readLabRecord } from './lab-boot.mjs'
import { personaViews, resolvePersonaRefs } from './persona-scan.mjs'
import { resolveProject } from './project-resolve.mjs'
import { resolveConnection, resolveHome } from './rpc.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {{ projectId: string, source: 'flag' | 'lab' | 'running_url' }} PersonaProject
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export const usage = (message, hint) => new CliError(message, { exitCode: 8, hint })

/** Human-mode emit: the same statuses and exit codes as the envelope, as plain lines. */
export function textEmit(ctx) {
  return (status, message, _data, fixes = []) => {
    const print = status === 'ok' ? ctx.out : ctx.err
    print(message)
    for (const fix of fixes) print(fix.command ? `  ${fix.text}: ${fix.command}` : `  ${fix.text}`)
    return AGENT_EXIT_CODES[status]
  }
}

export function connect(ctx, flags) {
  return resolveConnection(ctx, { url: flags.url, token: flags.token, home: resolveHome(ctx, flags.dir) })
}

/**
 * The project the command acts on: `--project <id>`, else the lab Kovo booted for the current folder, else the app
 * `kovo setup` chose (`project-resolve.mjs`).
 * @returns {Promise<PersonaProject>}
 */
export async function personaProject(ctx, flags) {
  if (flags.project !== undefined) {
    if (!UUID_RE.test(flags.project)) throw usage('--project must be a project id (UUID).', 'kovo runs list --json')
    return { projectId: flags.project, source: 'flag' }
  }
  const found = await resolveProject(ctx, resolveHome(ctx, flags.dir))
  switch (found.kind) {
    case 'lab':
    case 'running_url':
      if (UUID_RE.test(found.projectId)) return { projectId: found.projectId, source: found.kind }
      break
    case 'none':
      break
    default:
      throw new Error(`Unknown project kind: ${JSON.stringify(found)}`)
  }
  throw usage(
    'No project: pass --project <id> (project ids are in kovo runs list --json), or run this in the repo of a lab '
      + 'Kovo booted.',
    'kovo runs list --json',
  )
}

export function noPositionals(positionals) {
  if (positionals.length) throw usage(`Unexpected argument "${positionals[0]}".`, 'kovo persona --help')
}

export function personaRef(positionals, sub) {
  const ref = positionals[0]
  if (!ref) throw usage(`Name the persona: kovo persona ${sub} <handle|id>.`, 'kovo persona list --json')
  return String(ref)
}

/** One persona of a `projectData()` result by handle or id. @returns {PersonaView} */
export function pickPersona(detail, project, ref) {
  const personas = personaViews(detail)
  const resolved = resolvePersonaRefs(personas, [ref])
  if (resolved.kind === 'unknown') {
    const known = personas.map(p => p.handle).join(', ') || 'none yet'
    throw usage(`No persona "${ref}" in project ${project.projectId} (its personas: ${known}).`,
      `kovo persona list --project ${project.projectId} --json`)
  }
  return resolved.personas[0]
}

/** `--verify-path` names a path on the app (a leading `//` would name another host). */
export function checkVerifyPath(path, hint) {
  if (path !== undefined && (!path.startsWith('/') || path.startsWith('//'))) {
    throw usage('--verify-path must be a path on the app that starts with "/" (for example /account).', hint)
  }
}

/**
 * The lab a command here acts on (`project-resolve.mjs`), when it is the persona's project (null otherwise).
 * @param {{ cwd: string, platform: string, now: () => number }} ctx @param {string} home @param {PersonaProject} project
 * @returns {Promise<import('./project-resolve.mjs').ProjectLab | null>}
 */
export async function personaLab(ctx, home, project) {
  const found = await resolveProject(ctx, home)
  return found.kind === 'lab' && found.projectId === project.projectId ? found.lab : null
}

/**
 * The app's own origin in that lab, as its last boot recorded it (`data.origin`), or null.
 * @param {Parameters<typeof personaLab>[0]} ctx @param {string} home @param {PersonaProject} project
 */
export async function labAppOrigin(ctx, home, project) {
  const lab = await personaLab(ctx, home, project)
  return lab === null ? null : readLabRecord(home, lab.name)?.origin ?? null
}
