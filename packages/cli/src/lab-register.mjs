// The Kovo project a booted lab registers with: the one the lab record (or setup) names, else the local-lab project
// the server already holds for this lab's origin (the origin is unique per repo path and entry service, so a lost
// `~/.kovo/labs` record never creates a duplicate), else a new local-lab project seeded with the origin.
//
// A lab that turns `secureAddress` on or off gets other addresses, and what a project holds (sign-ins, findings, approvals) is of the
// old ones. So it gets another project: the one it had at these addresses before, else a new one.
import { randomUUID } from 'node:crypto'
import { redactText } from './fix-prompt.mjs'
import { isOtherForm } from './lab-engine.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {{ kind: 'none' } | { kind: 'gateway', origin: string, publicHeaders: { name: string, value: string }[] }} LabGateway
 *   the lab's second first-party origin (its Supabase gateway), which serves the app's API and no page, and the header lines
 *   every signed-out visitor sends it (`src/domain/lab-gateway.ts`)
 * @typedef {{ kind: 'registered', projectId: string } | { kind: 'changed', projectId: string, before: string, isNew: boolean }
 *   | { kind: 'failed', reason: string }} LabRegistration `changed`: another project than `before`, because the lab has other addresses
 *   now; `isNew`: it had none at these
 * @typedef {{ code: typeof PROJECT_CHANGED, message: string }} ProjectChangedWarning
 */

export const PROJECT_CHANGED = /** @type {const} */ ('lab_project_changed')

/** Project ids become a path under the server data volume: never anything but one plain path segment. */
export const isProjectId = id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)

/**
 * The server's local-lab project seeded with `origin`; the oldest one when earlier boots already made duplicates.
 * @param {unknown[]} projects `workspaceData().projects` @param {string} origin @returns {string | null}
 */
export function seededLabProject(projects, origin) {
  const matches = projects
    .filter(
      p =>
        p?.environment === 'local-lab' &&
        isProjectId(p.id) &&
        Array.isArray(p.seeds) &&
        p.seeds.includes(origin),
    )
    .sort((a, b) => (Number(a.createdAt) || 0) - (Number(b.createdAt) || 0) || String(a.id).localeCompare(b.id))
  return matches[0]?.id ?? null
}

/** The project's origins, whoever added them. @param {any} project @param {any[]} assets @returns {string[]} */
const originsOf = (project, assets) => [...(project?.seeds ?? []), ...assets.map(a => a?.origin)].map(String)

/**
 * What is to be done about the accounts of the project the lab has now. @param {{ platform: string }} ctx @param {string} projectId
 * @param {boolean} isNew @param {boolean} listed `.kovo/lab.json` lists some
 */
function accountsHere(ctx, projectId, isNew, listed) {
  const add = `\`${kovoCommand(['persona', 'add', '--all-lab-accounts', '--project', projectId, '--json'], ctx)}\``
  if (!isNew) {
    return 'The accounts and findings it had at this address are in it as before.' +
      (listed ? ` Only for accounts that .kovo/lab.json lists since then, run ${add} in the app's folder: it adds what is missing.` : '')
  }
  const own = 'with its own `kovo persona add` again, a `--login-url` at the new address'
  if (!listed) return `To add the accounts here, add each one ${own}: .kovo/lab.json lists none.`
  return `To add the accounts here, run ${add} in the app's folder: it adds those that .kovo/lab.json lists. Give it the flags of the ` +
    `first time, a \`--login-url\` at the new address. Add every other account ${own}.`
}

/**
 * What a boot says when the lab has another project than before. @param {{ platform: string }} ctx
 * @param {Exclude<LabRegistration, { kind: 'failed' }>} registered
 * @param {() => boolean} listsAccounts whether `.kovo/lab.json` has any for `--all-lab-accounts` @returns {ProjectChangedWarning[]}
 */
export function changedProjectWarnings(ctx, registered, listsAccounts) {
  if (registered.kind !== 'changed') return []
  const { projectId, before, isNew } = registered
  const now = isNew ? `made a new project for it (${projectId})` : `uses the project again that it had at this address (${projectId})`
  const message = `The address of this lab changed, because \`secureAddress\` in .kovo/lab.json did, so Kovo ${now}. The test accounts ` +
    `and findings of the project before (${before}) stay there. ${accountsHere(ctx, projectId, isNew, listsAccounts())}`
  return [{ code: PROJECT_CHANGED, message }]
}

/**
 * Reuse the known project (adding the origin as an approved first-party asset when it changed), unless it has the lab's addresses in
 * the other form, else the project already seeded with the origin, else create a local-lab project seeded with the origin (seeds are
 * approved in its default scope).
 * @param {LabRpc} rpc @param {string | null} knownId the lab record's (or setup's) project, null when none
 * @param {string} origin the app's @param {string} repoName @param {LabGateway} gateway approved like the app's origin, and
 *   registered as what it is, so no account is ever signed in or checked there @returns {Promise<LabRegistration>}
 */
export async function registerLabProject(rpc, knownId, origin, repoName, gateway) {
  const alsoOwn = gateway.kind === 'gateway' ? [gateway.origin] : []
  const own = (projectId, asset) =>
    rpc('addProjectAsset', { requestId: randomUUID(), projectId, origin: asset, source: 'kovo lab boot', thirdParty: false })
  const registerGateway = projectId => rpc('registerLabGateway', { requestId: randomUUID(), projectId, gateway })
  try {
    const ws = await rpc('workspaceData', undefined)
    const projects = Array.isArray(ws?.projects) ? ws.projects : []
    const isOfOtherForm = (/** @type {string[]} */ origins) => origins.some(other => isOtherForm(origin, other))
    const read = async projectId => {
      const detail = await rpc('projectData', { projectId })
      return { projectId, detail, assets: detail?.assets ?? [] }
    }
    const known = knownId !== null && projects.some(p => p?.id === knownId) ? await read(knownId) : null
    const knownOrigins = known === null ? [] : originsOf(known.detail?.project, known.assets)
    const left = known !== null && !knownOrigins.includes(origin) && isOfOtherForm(knownOrigins) ? known.projectId : null
    /** @param {string} projectId @param {string | null} before @param {boolean} isNew @returns {LabRegistration} */
    const registered = (projectId, before, isNew) =>
      before === null ? { kind: 'registered', projectId } : { kind: 'changed', projectId, before, isNew }
    const seeded = known === null || left !== null ? seededLabProject(projects, origin) : null
    const existing = seeded !== null ? await read(seeded) : left === null ? known : null
    if (existing !== null) {
      const { projectId, detail } = existing
      const has = existing.assets.map(a => a?.origin)
      for (const asset of [origin, ...alsoOwn].filter(o => !has.includes(o))) await own(projectId, asset)
      // A lab that no longer runs a gateway forgets the last boot's.
      if (gateway.kind === 'gateway' || detail?.project?.labGateway?.kind === 'gateway') await registerGateway(projectId)
      return registered(projectId, left, false)
    }
    const project = await rpc('createProject', {
      requestId: randomUUID(),
      name: `Lab · ${repoName}`.slice(0, 160),
      seeds: [origin],
      environment: 'local-lab',
    })
    if (!isProjectId(project?.id)) return { kind: 'failed', reason: 'The Kovo server returned no usable project id.' }
    for (const asset of alsoOwn) await own(project.id, asset)
    if (gateway.kind === 'gateway') await registerGateway(project.id)
    // Without a record of the lab only its old address says that there is one from before.
    const before = left ?? projects.find(p => p?.environment === 'local-lab' && isProjectId(p.id) && isOfOtherForm(originsOf(p, [])))?.id
    return registered(project.id, before ?? null, true)
  } catch (error) {
    const line =
      String(error?.message ?? error)
        .split(/\r?\n/)
        .find(l => l.trim() !== '') ?? 'unknown error'
    return {
      kind: 'failed',
      reason: `The Kovo server refused the lab project: ${redactText(line.trim(), { max: 300 })}`,
    }
  }
}
