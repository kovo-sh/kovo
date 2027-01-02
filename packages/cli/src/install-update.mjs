// Whether a newer Kovo exists for the install this computer has, and the command that installs it. An npm install follows
// the latest release; a git-ref install (`KOVO_INSTALL_REF`) follows its own ref with the installer of that ref, never
// the release guide.
import { updateCommand } from './install-behind.mjs'
import { isPrivacySwitchOn } from './privacy-switch.mjs'
import { compareReleaseTags, fetchLatestReleaseTag, fetchNewestCommit } from './stack-release.mjs'
import { DEFAULT_IMAGE_TAG, installSource } from './version.mjs'

/**
 * @typedef {{ kind: 'current', what: string }
 *   | { kind: 'available', what: string, command: string }
 *   | { kind: 'pinned', what: string }
 *   | { kind: 'unknown', reason: string, command: string }} InstallUpdate
 *   `current`: this is the newest there is (`what` names it); `available`: `what` is newer and `command` installs it;
 *   `pinned`: the install names one commit or release (`what`), so nothing updates it;
 *   `unknown`: GitHub did not answer (or lookups are switched off), as `reason` says
 */

/** @param {string} what @param {boolean} current @param {string} command @returns {InstallUpdate} */
const compared = (what, current, command) => (current ? { kind: 'current', what } : { kind: 'available', what, command })

/**
 * @param {object} ctx CLI context (`ctx.installSource` is the test seam `resolveStackConfig` reads)
 * @param {import('./stack-release.mjs').Patience} patience @returns {Promise<InstallUpdate>}
 */
export async function installUpdate(ctx, patience) {
  const update = updateCommand(ctx)
  if (update.kind === 'pinned') return update
  const { command } = update
  const source = (ctx.installSource ?? installSource)()
  const offline = isPrivacySwitchOn(ctx.env.KOVO_OFFLINE) || ctx.env.KOVO_DISABLE_UPDATE_CHECK === '1'
  const switchedOff = { kind: 'unanswered', reason: 'Update checks are switched off (KOVO_OFFLINE or KOVO_DISABLE_UPDATE_CHECK).' }
  switch (source.kind) {
    case 'package': {
      const latest = offline ? switchedOff : await fetchLatestReleaseTag(ctx, patience)
      if (latest.kind === 'unanswered') return { kind: 'unknown', reason: latest.reason, command }
      const release = updateCommand(ctx, 'release')
      if (release.kind === 'pinned') return release
      return compared(`Kovo ${latest.value}`, compareReleaseTags(latest.value, DEFAULT_IMAGE_TAG) <= 0, release.command)
    }
    case 'installed': {
      const newest = offline ? switchedOff : await fetchNewestCommit(ctx, source.ref, patience)
      if (newest.kind === 'unanswered') return { kind: 'unknown', reason: newest.reason, command }
      return compared(`commit ${newest.value.slice(0, 12)} of ${source.ref}`, newest.value === source.commit, command)
    }
    default:
      throw new Error(`unhandled install source: ${JSON.stringify(source)}`)
  }
}
