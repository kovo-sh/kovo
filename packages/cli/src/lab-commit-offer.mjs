// @ts-check
// The question whether to commit the lab setup in `<repo>/.kovo/`: once for each app, at the end of setup, and only when git has files
// there that are new to it. Kovo never commits; the user decides.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { isTold, nameEnd } from './told.mjs'

/**
 * @typedef {{ kind: 'new_files', repo: string, files: string[] } | { kind: 'nothing' }} LabCommitOffer `files`: by their path in the
 *   repo; `nothing`: the app is no folder or no git repo, git ignores or has all of the lab, or the question was asked before
 */

/** @param {string} repo @returns {import('./told.mjs').End} */
const askedOf = repo => ({ thing: `lab_commit:${repo}`, mark: 'asked' })

/**
 * @param {{ runner: (command: string, args: string[], options: object) => Promise<{ code: number, stdout: string }> }} ctx
 * @param {string} home @param {string | null} repo host path of the app, or null when the app is a running URL
 * @returns {Promise<LabCommitOffer>}
 */
export async function labCommitOffer(ctx, home, repo) {
  if (repo === null || !existsSync(join(repo, '.kovo')) || !existsSync(join(repo, '.git'))) return { kind: 'nothing' }
  if (isTold(home, askedOf(repo))) return { kind: 'nothing' }
  const args = ['-C', repo, '-c', 'core.fsmonitor=false', 'ls-files', '-z', '--others', '--exclude-standard', '--', '.kovo']
  const { code, stdout } = await ctx.runner('git', args, {})
  const files = code === 0 ? stdout.split('\0').filter(Boolean) : []
  return files.length === 0 ? { kind: 'nothing' } : { kind: 'new_files', repo, files }
}

/**
 * The sentences that the ready message ends with (leading space), or ''. A person reads them as `person-words.mjs` has them. Once the
 * answer with them is out, the question counts as asked.
 * @param {import('./told.mjs').Names} ctx @param {string} home @param {LabCommitOffer} offer
 */
export function commitOfferText(ctx, home, offer) {
  switch (offer.kind) {
    case 'new_files':
      nameEnd(ctx, home, askedOf(offer.repo))
      return ` Ask the user (and never commit for them): "Git does not know these lab files yet: ${offer.files.join(', ')}. ` +
        'Do you want to commit them, so that anyone can start the same lab? Secrets stay in `.kovo/.env`, which git ignores."'
    case 'nothing':
      return ''
    default:
      throw new Error(`Unexpected lab commit offer: ${String(/** @type {any} */ (offer).kind)}`)
  }
}
