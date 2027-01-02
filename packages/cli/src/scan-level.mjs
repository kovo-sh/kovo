// @ts-check
// What `kovo scan` may send to the lab, and how fast: the same as the recommended scan of the dashboard. The server calls it the
// capability tier of the run.
import { secureLabOf } from './lab-engine.mjs'

/** @typedef {1 | 2 | 3} ScanLevel 1: requests that read; 2: POST too; 3: everything, also PUT, PATCH, DELETE and uploads */

/**
 * Requests per second and address. Mirrors the supervised scan of `SCAN_MODES` in src/components/project/ProjectNewRunSheet.tsx (this
 * zero-dependency package cannot import src/); tests/cli-live-target.test.ts pins the two equal.
 */
export const SCAN_MAX_RPS = 5

/**
 * Whether the server lets a scan of level 3 change data at this address of a lab. Of the `*.localhost` names it does so only at those
 * that Kovo gives; at any other one it refuses each change, and lets a scan of level 2 send its POST. Mirrors
 * `isLocalLabAutoApprovalOrigin` in src/server/core/ports/floor-and-load.ts; tests/cli-live-target.test.ts pins the two equal.
 * @param {string} origin an address that `isLabOrigin` takes
 */
export function takesChanges(origin) {
  const { hostname } = new URL(origin)
  return !hostname.endsWith('.localhost') || secureLabOf(hostname) !== null
}

/** The level of a scan whose user named none. @param {string[]} origins what it covers @returns {ScanLevel} */
export const defaultLevel = origins => (origins.every(takesChanges) ? 3 : 2)

/** The gate of a lab lets the app call the real services in test mode that the lab file lists. */
const WHERE = 'Kovo tests nothing outside the lab, but the app may itself call a real service that its lab file allows in test mode.'

/**
 * `data.changes`: what a scan of this level does to the data, in words for the user.
 * @param {unknown} level as the run has it: an older Kovo may have given it one that is none of these, which has no words (null)
 */
export function whatItChanges(level) {
  switch (level) {
    case 1:
      return 'This scan only sends requests that read: no POST, PUT, PATCH or DELETE and no uploads.'
    case 2:
      return `This scan changes data in the lab, but only with POST: it sends no PUT, PATCH or DELETE and no uploads. ${WHERE}`
    case 3:
      return `This scan changes data in the lab: it also edits, deletes and uploads. ${WHERE}`
    default:
      return null
  }
}
