// The Kovo project a booted lab registers with: the one the lab record (or setup) names, else the local-lab project
// the server already holds for this lab's origin (the origin is unique per repo path and entry service, so a lost
// `~/.kovo/labs` record never creates a duplicate), else a new local-lab project seeded with the origin.
import { randomUUID } from 'node:crypto'
import { redactText } from './fix-prompt.mjs'

/**
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {{ kind: 'none' } | { kind: 'gateway', origin: string, publicHeaders: { name: string, value: string }[],
 *     tokens: { kind: 'as_sent' } | { kind: 'audience', audience: string },
 *     calledAs: { kind: 'itself' } | { kind: 'other', origin: string, dataPath: string } }} LabGateway
 *   the lab's second first-party origin (its Supabase gateway, or its Firestore), which serves the app's API and no page, the header
 *   lines every signed-out visitor sends it, whose tokens go there, and under which address the pages call it
 *   (`src/domain/lab-gateway.ts`)
 * @typedef {{ kind: 'none' } | { kind: 'removed', origin: string }} OldGateway the address an earlier boot had put into the project
 *   and this one took out
 * @typedef {{ kind: 'registered', projectId: string, oldGateway: OldGateway } | { kind: 'failed', reason: string }} LabRegistration
 */

/** How the project says that a boot put an address there. */
const BY_BOOT = 'kovo lab boot'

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

/**
 * Reuse the known project (adding the origin as an approved first-party asset when it changed), else the project
 * already seeded with the origin, else create a local-lab project seeded with the origin (seeds are approved in its
 * default scope).
 * @param {LabRpc} rpc @param {string | null} knownId the lab record's (or setup's) project, null when none
 * @param {string} origin the app's @param {string} repoName @param {LabGateway} gateway approved like the app's origin, and
 *   registered as what it is, so no account is ever signed in or checked there @returns {Promise<LabRegistration>}
 */
export async function registerLabProject(rpc, knownId, origin, repoName, gateway) {
  const alsoOwn = gateway.kind === 'gateway' ? [gateway.origin] : []
  const own = (projectId, asset) =>
    rpc('addProjectAsset', { requestId: randomUUID(), projectId, origin: asset, source: BY_BOOT, thirdParty: false })
  const registerGateway = projectId => rpc('registerLabGateway', { requestId: randomUUID(), projectId, gateway })
  try {
    const ws = await rpc('workspaceData', undefined)
    const projects = Array.isArray(ws?.projects) ? ws.projects : []
    const existing =
      knownId !== null && projects.some(p => p?.id === knownId) ? knownId : seededLabProject(projects, origin)
    if (existing !== null) {
      const detail = await rpc('projectData', { projectId: existing })
      const known = (detail?.assets ?? []).map(a => a?.origin)
      for (const asset of [origin, ...alsoOwn].filter(o => !known.includes(o))) await own(existing, asset)
      const old = detail?.project?.labGateway
      // The address goes first: a boot that breaks off between the two finds it again by what is still registered.
      const oldGateway = await withoutOldGateway(rpc, existing, detail, [origin, ...alsoOwn])
      // A lab that no longer runs a gateway forgets the last boot's.
      if (gateway.kind === 'gateway' || old?.kind === 'gateway') await registerGateway(existing)
      return { kind: 'registered', projectId: existing, oldGateway }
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
    return { kind: 'registered', projectId: project.id, oldGateway: { kind: 'none' } }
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

/**
 * Take the address of the gateway before out of the project when the lab has another one now, or none: nothing answers there any more.
 * One that somebody else put into the project stays.
 * @param {LabRpc} rpc @param {string} projectId @param {any} detail `projectData` @param {string[]} own the lab's addresses now
 * @returns {Promise<OldGateway>}
 */
async function withoutOldGateway(rpc, projectId, detail, own) {
  const old = detail?.project?.labGateway
  if (old?.kind !== 'gateway' || own.includes(old.origin)) return { kind: 'none' }
  const asset = (detail.assets ?? []).find(a => a?.origin === old.origin && a.source === BY_BOOT)
  if (asset === undefined) return { kind: 'none' }
  await rpc('removeProjectAsset', { requestId: randomUUID(), projectId, assetId: asset.id })
  return { kind: 'removed', origin: old.origin }
}
