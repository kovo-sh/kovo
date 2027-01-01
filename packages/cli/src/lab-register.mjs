// The Kovo project a booted lab registers with: the one the lab record (or setup) names, else the local-lab project
// the server already holds for this lab's origin (the origin is unique per repo path and entry service, so a lost
// `~/.kovo/labs` record never creates a duplicate), else a new local-lab project seeded with the origin.
//
// A lab that turns `secureAddress` on or off gets other addresses, and what a project holds (sign-ins, findings, approvals) is of the
// old ones. So it gets another project: the one it had at these addresses before, else a new one.
import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { redactText } from './fix-prompt.mjs'
import { isOtherForm } from './lab-engine.mjs'
import { isLabProject } from './lab-origin.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {{ kind: 'none' } | { kind: 'gateway', origin: string, publicHeaders: { name: string, value: string }[],
 *     tokens: { kind: 'as_sent' } | { kind: 'audience', audience: string, issuer: string },
 *     calledAs: { kind: 'itself' } | { kind: 'other', origin: string, dataPath: string } }} LabGateway
 *   the lab's second first-party origin (its Supabase gateway, or its Firestore), which serves the app's API and no page, the header
 *   lines every signed-out visitor sends it, whose tokens go there, and under which address the pages call it
 *   (`src/domain/lab-gateway.ts`)
 * @typedef {{ kind: 'none' } | { kind: 'removed', origins: string[] }} OldGateway the addresses that earlier boots had put into the
 *   project and this one took out
 * @typedef {'whole' | 'server_too_old'} GatewayTaken `server_too_old`: the server knows no rule about tokens, so the project has neither
 *   the gateway nor its address
 * @typedef {{ kind: 'registered', projectId: string, oldGateway: OldGateway, taken: GatewayTaken }
 *   | { kind: 'changed', projectId: string, before: string, isNew: boolean, oldGateway: OldGateway, taken: GatewayTaken }
 *   | { kind: 'failed', reason: string }} LabRegistration `changed`: another project than `before`, because the lab has other addresses
 *   now; `isNew`: it had none at these
 * @typedef {import('./lab-news.mjs').Happened<typeof PROJECT_CHANGED>} ProjectChangedWarning
 */

/** How the project says that a boot put an address there. */
const BY_BOOT = 'kovo lab boot'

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
        isLabProject(p) && isProjectId(p.id) && p.seeds.includes(origin),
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
  const did = isNew ? `made a new project for it (${projectId})` : `took the project again that it had had at that address (${projectId})`
  const past = `The address of this lab changed, because \`secureAddress\` in .kovo/lab.json did, so Kovo ${did}. The test accounts and ` +
    `findings of the project before (${before}) stayed there.`
  return [{ code: PROJECT_CHANGED, message, past }]
}

/** Adds an address that the lab stands for. @param {LabRpc} rpc */
const addByBoot = rpc => (/** @type {string} */ projectId, /** @type {string} */ asset) =>
  rpc('addProjectAsset', { requestId: randomUUID(), projectId, origin: asset, source: BY_BOOT, thirdParty: false })

/**
 * Reuse the known project (adding the origin as an approved first-party asset when it changed), unless it has the lab's addresses in
 * the other form, else the project already seeded with the origin, else create a local-lab project seeded with the origin (seeds are
 * approved in its default scope).
 * @param {LabRpc} rpc @param {string | null} knownId the lab record's (or setup's) project, null when none
 * @param {string} origin the app's @param {string} repoName @param {LabGateway} gateway approved like the app's origin, and
 *   registered as what it is, so no account is ever signed in or checked there
 * @param {string[]} [named] the other addresses that this boot stands for: they stay, and are added elsewhere (`lab-address.mjs`)
 * @returns {Promise<LabRegistration>}
 */
export async function registerLabProject(rpc, knownId, origin, repoName, gateway, named = []) {
  const own = addByBoot(rpc)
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
    /** @param {string} projectId @param {string | null} before @param {boolean} isNew @param {{ oldGateway: OldGateway, taken: GatewayTaken }} of
     * @returns {LabRegistration} */
    const registered = (projectId, before, isNew, of) =>
      before === null ? { kind: 'registered', projectId, ...of } : { kind: 'changed', projectId, before, isNew, ...of }
    const seeded = known === null || left !== null ? seededLabProject(projects, origin) : null
    const existing = seeded !== null ? await read(seeded) : left === null ? known : null
    if (existing !== null) {
      const { projectId, detail } = existing
      const has = existing.assets.map(a => a?.origin)
      if (!has.includes(origin)) await own(projectId, origin)
      const { taken, assets } = await registerGateway(rpc, own, { ...existing, gateway, before: detail?.project?.labGateway })
      const stands = [origin, ...named, ...(gateway.kind === 'gateway' ? [gateway.origin] : [])]
      return registered(projectId, left, false, { oldGateway: await withoutOldAddresses(rpc, projectId, assets, stands), taken })
    }
    const project = await rpc('createProject', {
      requestId: randomUUID(),
      name: `Lab · ${repoName}`.slice(0, 160),
      seeds: [origin],
      // For a server from before a project was a lab by its addresses; a newer one ignores it.
      environment: 'local-lab',
    })
    if (!isProjectId(project?.id)) return { kind: 'failed', reason: 'The Kovo server returned no usable project id.' }
    const { taken } = await registerGateway(rpc, own, { projectId: project.id, assets: [], gateway, before: undefined })
    // Without a record of the lab only its old address says that there is one from before.
    const before = left ?? projects.find(p => isLabProject(p) && isProjectId(p.id) && isOfOtherForm(originsOf(p, [])))?.id
    return registered(project.id, before ?? null, true, { oldGateway: { kind: 'none' }, taken })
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
 * Give the project the lab's gateway, or take the last boot's from it. A server drops what it does not know of a registration without a
 * word, and a gateway without its rule about tokens would get any of them. So the boot reads back what the server took of that rule;
 * when that is not all of it, the project has neither the gateway nor the address that a boot added for it.
 * @param {LabRpc} rpc @param {(projectId: string, asset: string) => Promise<any>} own adds an address
 * @param {{ projectId: string, assets: any[], gateway: LabGateway, before: any }} project `before`: the gateway it has
 * @returns {Promise<{ taken: GatewayTaken, assets: any[] }>} `assets`: those of before, and none that this took out
 */
async function registerGateway(rpc, own, { projectId, assets, gateway, before }) {
  const register = (/** @type {LabGateway} */ now) => rpc('registerLabGateway', { requestId: randomUUID(), projectId, gateway: now })
  if (gateway.kind === 'none') {
    if (before?.kind === 'gateway') await register(gateway)
    return { taken: 'whole', assets }
  }
  if (!assets.some(a => a?.origin === gateway.origin)) await own(projectId, gateway.origin)
  await register(gateway)
  if (gateway.tokens.kind === 'as_sent') return { taken: 'whole', assets }
  const detail = await rpc('projectData', { projectId })
  if (isDeepStrictEqual(detail?.project?.labGateway?.tokens, gateway.tokens)) return { taken: 'whole', assets }
  await register({ kind: 'none' })
  await withoutOldAddresses(rpc, projectId, (detail?.assets ?? []).filter(a => a?.origin === gateway.origin), [])
  return { taken: 'server_too_old', assets: assets.filter(a => a?.origin !== gateway.origin) }
}

/**
 * For a restore, whose project a boot registered: whether the project has the lab's gateway with its rule about tokens. A server that was
 * too old for the rule then may know it now, so a gateway that is not there is given to the project as a boot does it.
 * @param {LabRpc} rpc @param {string} projectId @param {LabGateway} gateway
 * @returns {Promise<{ oldGateway: OldGateway, taken: GatewayTaken }>}
 */
export async function gatewayAgain(rpc, projectId, gateway) {
  const oldGateway = /** @type {const} */ ({ kind: 'none' })
  if (gateway.kind === 'none' || gateway.tokens.kind === 'as_sent') return { oldGateway, taken: 'whole' }
  const { assets = [], project } = (await rpc('projectData', { projectId })) ?? {}
  const before = project?.labGateway
  if (isDeepStrictEqual(before?.tokens, gateway.tokens)) return { oldGateway, taken: 'whole' }
  return { oldGateway, taken: (await registerGateway(rpc, addByBoot(rpc), { projectId, assets, gateway, before })).taken }
}

/**
 * Take every address out that an earlier boot had put into the project and that this one does not stand for: nothing answers there any
 * more. The project says of each address who added it, so one that a boot left when it broke off goes too, and a person's stays.
 * @param {LabRpc} rpc @param {string} projectId @param {any[]} assets the project's @param {string[]} stands the lab's addresses now
 * @returns {Promise<OldGateway>}
 */
async function withoutOldAddresses(rpc, projectId, assets, stands) {
  const old = assets.filter(a => a?.source === BY_BOOT && !stands.includes(a.origin))
  for (const { id } of old) await rpc('removeProjectAsset', { requestId: randomUUID(), projectId, assetId: id })
  return old.length === 0 ? { kind: 'none' } : { kind: 'removed', origins: old.map(({ origin }) => String(origin)) }
}
