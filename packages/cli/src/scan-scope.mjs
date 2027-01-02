// Which addresses a scan covers. The project knows the addresses of its lab: `kovo lab boot` put them there. So a scan of a lab covers
// all that the project approves, whichever of them `--origin` names, and the answer and the report name those it leaves out.
import { labRecords } from './lab-record.mjs'
import { ownerLab } from './scan-target.mjs'

/**
 * @typedef {{ id: string, origin: string, thirdParty?: boolean }} Candidate an address of the project, as the run lists it
 * @typedef {{ origin: string, reason: string }} LeftOutAddress
 * @typedef {{ kind: 'recorded', covers: string[], notCovered: LeftOutAddress[] } | { kind: 'not_recorded' }} ScanCoverage
 *   `not_recorded`: nothing is approved yet, or the server does not say; never the same as "covers nothing"
 */

/** Whether an address is one of a lab that has another project. @param {string} home @param {string} projectId */
function ofAnotherLab(home, projectId) {
  const labs = labRecords(home)
  return (/** @type {string} */ origin) => {
    const lab = ownerLab(labs, origin)
    return lab !== null && lab.record.projectId !== projectId
  }
}

/** What the server recommends: the addresses approved in the project's inventory; else every one that is the project's own. */
function recommendedIds(data, /** @type {Candidate[]} */ candidates) {
  const ids = data.recommendedScopeAssetIds
  return Array.isArray(ids) && ids.length > 0 ? ids : candidates.filter(c => !c.thirdParty).map(c => c.id)
}

/**
 * The assets to approve for a run that waits for its scope: what a scan without `--origin` covers, and what `--origin` names.
 * @param {string} home @param {{ projectId: string, named: string[] }} scan @param {any} data its `runData`
 * @returns {string[]}
 */
export function scopeAssetIds(home, { projectId, named }, data) {
  /** @type {Candidate[]} */
  const candidates = Array.isArray(data.run.candidates) ? data.run.candidates : []
  const asked = candidates.filter(c => !c.thirdParty && named.includes(c.origin)).map(c => c.id)
  const wanted = new Set([...recommendedIds(data, candidates), ...asked])
  const isForeign = ofAnotherLab(home, projectId)
  return candidates.filter(c => wanted.has(c.id) && !isForeign(c.origin)).map(c => c.id)
}

/**
 * The project's own addresses that a scan will cover, before its run lists any: those approved in the inventory, else all.
 * @param {string} home @param {string} projectId @param {any} detail its `projectData` @returns {string[]}
 */
export function addressesToCover(home, projectId, detail) {
  const inventory = detail?.project?.defaultScope ?? []
  const isForeign = ofAnotherLab(home, projectId)
  /** @type {Candidate[]} */
  const assets = detail?.assets ?? []
  const own = assets.filter(a => !a.thirdParty && !isForeign(a.origin)).map(a => a.origin)
  return inventory.length > 0 ? own.filter(origin => inventory.includes(origin)) : own
}

/**
 * The project's addresses that a run covers, and those it does not, each with the reason.
 * @param {string} home @param {any} data its `runData` @returns {ScanCoverage}
 */
export function scanCoverage(home, data) {
  const { candidates, approved, projectId } = data?.run ?? {}
  if (!Array.isArray(candidates) || !Array.isArray(approved) || approved.length === 0) return { kind: 'not_recorded' }
  const isForeign = ofAnotherLab(home, projectId)
  const inventory = data.project?.defaultScope
  const reasonFor = (/** @type {Candidate} */ { origin, thirdParty }) => {
    if (thirdParty) return 'the project has it as a third-party service'
    if (isForeign(origin)) return 'it belongs to the lab of another app'
    if (Array.isArray(inventory) && !inventory.includes(origin)) return "it is not approved in the project's inventory"
    return 'it was not approved for this scan'
  }
  return {
    kind: 'recorded',
    covers: candidates.filter(c => approved.includes(c.id)).map(c => c.origin),
    notCovered: candidates.filter(c => !approved.includes(c.id)).map(c => ({ origin: c.origin, reason: reasonFor(c) })),
  }
}

/** `data.target` of an answer: what the scan was asked for, with the addresses. @template {object} T @param {T} target @param {ScanCoverage} coverage */
export const coveredTarget = (target, coverage) =>
  coverage.kind === 'recorded' ? { ...target, covers: coverage.covers, notCovered: coverage.notCovered } : target

/**
 * One line for people and agents, `''` when a scan of a lab covers every address. The record of a scan that an older Kovo made can name
 * a target of another kind: only `data.target` and the report list its addresses. @param {{ kind: string } | null} target @param {ScanCoverage} coverage
 */
export const leftOutSentence = (target, coverage) =>
  target?.kind === 'local_lab' && coverage.kind === 'recorded' && coverage.notCovered.length > 0
    ? `Not covered by this scan: ${coverage.notCovered.map(({ origin, reason }) => `${origin} (${reason})`).join(', ')}.`
    : ''
