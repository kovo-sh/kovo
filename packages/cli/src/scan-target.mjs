// What `kovo scan` targets: the origin a user names, the lab that has it, and the named spend caps. An origin is a lab one only
// when Kovo itself booted that lab (a `<kovoHome>/labs/*.json` record).
import { isPublicDnsShape } from './lab-compose-policy.mjs'
import { isOwnLabHost } from './lab-engine.mjs'
import { labRecords } from './lab-record.mjs'
import { CliError, isLoopbackHostname } from './util.mjs'

/**
 * Named spend caps (USD). Mirrors `budgetPresets` in src/domain/primitives.ts (this zero-dependency
 * package cannot import src/); tests/budget-presets.test.ts pins the two tables equal.
 */
export const BUDGET_PRESETS = Object.freeze({ quick: 10, standard: 25, deep: 50 })
/** Spend preset for a lab scan (the server default) unless the user picks `--budget` / `--budget-usd`. */
export const LAB_DEFAULT_BUDGET_PRESET = 'standard'

/**
 * @typedef {{kind:'local_lab', projectId:string|null, origins:string[]}
 *   | {kind:'too_many_labs', origins:string[]}
 *   | {kind:'outside_labs', origins:string[]}} LabTargetGate
 *   `local_lab.origins` are the `--origin` values with a lab's forwarded host port (`127.0.0.1:<port>`) rewritten to
 *   the lab origin Kovo reaches; `projectId` is `--project`, else the project of the lab the origins belong to. In a lab they say
 *   which lab, never which part of it (`scan-scope.mjs`).
 *   `too_many_labs.origins`: the app's address of each. `outside_labs.origins`: the addresses that no lab has.
 */

/** Normalize a user-given URL to its origin; `label` names the flag or argument in the (usage) error. */
export function normalizeOrigin(raw, label = '--origin') {
  let parsed
  try {
    parsed = new URL(String(raw))
  } catch {
    throw new CliError(`${label} must be an absolute http(s) URL (got "${raw}").`, { exitCode: 8 })
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new CliError(`${label} must use http:// or https://.`, { exitCode: 8 })
  }
  return parsed.origin
}

/** @typedef {ReturnType<typeof labRecords>[number]} BootedLab */

/**
 * The lab that has this address: the app's own, or any other one under a name that only this lab has (its Supabase gateway).
 * @param {BootedLab[]} labs @param {string} origin @returns {BootedLab | null}
 */
export function ownerLab(labs, origin) {
  if (!URL.canParse(origin)) return null
  const { hostname } = new URL(origin)
  return labs.find(({ record }) => record.origin === origin) ??
    labs.find(({ project }) => canBeLabAsset(origin) && isOwnLabHost(project, hostname)) ?? null
}

/**
 * The lab an origin belongs to, and the origin as Kovo reaches it: a loopback port that the lab forwards from the host (`hostPorts`)
 * is the app's lab origin. @param {BootedLab[]} labs @param {string} origin @returns {{ origin: string, lab: BootedLab | null }}
 */
function labFor(labs, origin) {
  const owner = ownerLab(labs, origin)
  if (owner !== null) return { origin, lab: owner }
  const url = new URL(origin)
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80))
  const forwarded = url.protocol === 'http:' && isLoopbackHostname(url.hostname)
  const lab = labs.find(({ record }) => forwarded && record.origin !== '' && record.hostPorts.includes(port)) ?? null
  return { origin: lab?.record.origin ?? origin, lab }
}

/**
 * Whether an asset of a lab's project can be another container of that lab (its gateway, an API) or this computer. The lab
 * record names the app's origin only, and the lab policy gives no container a public DNS name. @param {string} origin
 */
function canBeLabAsset(origin) {
  const { hostname } = new URL(origin)
  return isLoopbackHostname(hostname) || !isPublicDnsShape(hostname)
}

/**
 * Decide whether a scan stays inside one of Kovo's labs. `origins` are the normalized `--origin` values and `projectAssets`
 * the reused project's first-party asset origins (the scan approves both); `projectId` is `--project` (or null). A lab's project never
 * makes a live origin a lab one: it only vouches for its registered assets that {@link canBeLabAsset}.
 * @param {string} home @param {{origins:string[], projectAssets:string[], projectId:string|null}} scan
 * @returns {LabTargetGate}
 */
export function gateScanTarget(home, scan) {
  const labs = labRecords(home)
  const matched = [...scan.origins, ...scan.projectAssets].map(origin => labFor(labs, origin))
  const named = matched.slice(0, scan.origins.length)
  const labOrigins = [...new Set(named.map(m => m.origin))]
  const firstLab = matched.find(m => m.lab !== null)?.lab?.record ?? null
  const ownLab = labs.find(({ record }) => record.projectId === scan.projectId) ?? null
  // One lab, one project: the address of a second lab would become the first one's.
  const asked = [ownLab, ...named.map(m => m.lab)].filter(lab => lab !== null)
  const each = new Map(asked.map(({ record }) => [record.projectId, record.origin]))
  if (each.size > 1) return { kind: 'too_many_labs', origins: [...each.values()] }
  const labAssets = new Set(scan.projectId !== null && ownLab !== null ? scan.projectAssets.filter(canBeLabAsset) : [])
  const live = [...new Set(matched.filter(m => m.lab === null && !labAssets.has(m.origin)).map(m => m.origin))]
  if (live.length === 0) return { kind: 'local_lab', projectId: scan.projectId ?? firstLab?.projectId ?? null, origins: labOrigins }
  return { kind: 'outside_labs', origins: live }
}
