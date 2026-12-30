// Whether the agent offers to commit the lab setup in `<repo>/.kovo/`. Only a git work tree has something to commit
// to: a folder or an archive download without `.git` gets no offer.
import { existsSync } from 'node:fs'
import { join } from 'node:path'

/**
 * @typedef {{ kind: 'git' } | { kind: 'no_git' } | { kind: 'no_lab' }} LabCommitOffer
 *   `git`: `.kovo/` exists in a git work tree; `no_git`: `.kovo/` exists but the app is not a git repo;
 *   `no_lab`: no repo (a running URL) or no `.kovo/` lab to commit
 */

/**
 * With the question the agent asks, word for word; a person reads it as `person-words.mjs` has it. Kovo never commits; the user
 * decides.
 */
const LAB_COMMIT_OFFER =
  ' If you have not asked yet, ask the user (and never commit for them): "Kovo\'s lab setup is in `.kovo/`. ' +
  'Do you want to commit it so anyone can boot the same lab? Secrets stay in `.kovo/.env`, which git ignores."'

/**
 * @param {string | null} repo host path of the app, or null when the app is a running URL
 * @returns {LabCommitOffer}
 */
export function labCommitOffer(repo) {
  if (repo === null || !existsSync(join(repo, '.kovo'))) return { kind: 'no_lab' }
  return existsSync(join(repo, '.git')) ? { kind: 'git' } : { kind: 'no_git' }
}

/**
 * The sentence an agent-facing `message` ends with (leading space), or '' when there is nothing to commit to.
 * @param {LabCommitOffer} offer
 * @returns {string}
 */
export function commitOfferText(offer) {
  switch (offer.kind) {
    case 'git':
      return LAB_COMMIT_OFFER
    case 'no_git':
    case 'no_lab':
      return ''
    default:
      throw new Error(`Unexpected lab commit offer: ${String(/** @type {any} */ (offer).kind)}`)
  }
}
