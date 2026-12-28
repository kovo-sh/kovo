// Whether a newer Kovo exists for the install this computer has, and the command that installs it. An npm install follows
// the latest release; a git-ref install (`KOVO_INSTALL_REF`) follows its own ref with the installer of that ref, never
// the release guide.
import { updateCommand } from './install-behind.mjs'
import { compareReleaseTags, fetchLatestReleaseTag, fetchNewestCommit } from './stack-release.mjs'
import { DEFAULT_IMAGE_TAG, installSource } from './version.mjs'

/**
 * @typedef {{ kind: 'current', what: string }
 *   | { kind: 'available', what: string, command: string }
 *   | { kind: 'pinned', what: string }
 *   | { kind: 'unknown', command: string }} InstallUpdate
 *   `current`: this is the newest there is (`what` names it); `available`: `what` is newer and `command` installs it;
 *   `pinned`: the install names one commit or release (`what`), so nothing updates it;
 *   `unknown`: GitHub did not answer (or lookups are switched off)
 */

/** @param {string} what @param {boolean} current @param {string} command @returns {InstallUpdate} */
const compared = (what, current, command) => (current ? { kind: 'current', what } : { kind: 'available', what, command })

/**
 * @param {object} ctx CLI context (`ctx.installSource` is the test seam `resolveStackConfig` reads)
 * @returns {Promise<InstallUpdate>}
 */
export async function installUpdate(ctx) {
  const update = updateCommand(ctx)
  if (update.kind === 'pinned') return update
  const { command } = update
  const source = (ctx.installSource ?? installSource)()
  const offline = ctx.env.KOVO_OFFLINE === '1' || ctx.env.KOVO_DISABLE_UPDATE_CHECK === '1'
  switch (source.kind) {
    case 'package': {
      const latest = offline ? null : await fetchLatestReleaseTag(ctx)
      if (latest === null) return { kind: 'unknown', command }
      return compared(`Kovo ${latest}`, compareReleaseTags(latest, DEFAULT_IMAGE_TAG) <= 0, command)
    }
    case 'installed': {
      const newest = offline ? null : await fetchNewestCommit(ctx, source.ref)
      if (newest === null) return { kind: 'unknown', command }
      return compared(`commit ${newest.slice(0, 12)} of ${source.ref}`, newest === source.commit, command)
    }
    default:
      throw new Error(`unhandled install source: ${JSON.stringify(source)}`)
  }
}
