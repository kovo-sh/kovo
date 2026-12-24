// Which hosts a lab's image builds may reach, and the one learning build that finds out. The first image build of a lab
// whose `.kovo/lab.json` has no `buildHosts` may reach any public host (never a private, loopback, link-local or metadata
// address, the host itself or another lab: the build gate judges by resolved address, `assets/lab-egress/gate.mjs`). Kovo
// writes the hosts it made a connection to into `buildHosts`, and every later build is locked to that list. The list is
// written once, whether or not that build succeeds: after a failed one it may be short, and only
// `kovo lab boot --learn-build-hosts` opens the build again (it adds to the list, since cached steps download nothing).
// The running lab and scans never learn.
import { networkInterfaces } from 'node:os'
import { isHostName, recordBuildHosts } from './lab-repo-config.mjs'

/**
 * @typedef {import('./lab-repo-config.mjs').RecordedBuildHosts} RecordedBuildHosts
 * @typedef {{ kind: 'locked', hosts: string[] } | { kind: 'learn', hosts: string[], hostAddresses: string[] }} BuildReach
 *   what the image builds may reach besides package registries and `externalServices`: the recorded hosts only, or any
 *   public host too (`hosts`: those recorded before; `hostAddresses`: this computer's own addresses, never dialed)
 * @typedef {{ kind: 'read', hosts: string[] } | { kind: 'unread' }} ReachedHosts the hosts a learning build connected to,
 *   as its gate logged them; `unread`: Kovo could not read that log
 * @typedef {{ kind: 'not_built' } | { kind: 'locked', hosts: string[] }
 *   | { kind: 'learned', learned: string[], hosts: string[], message: string }
 *   | { kind: 'unrecorded', message: string }} BuildHostsReport the boot's `data.buildHosts`. `learned`: the hosts this
 *   build added; `hosts`: the whole list builds are locked to now; `message`: one line for the user
 */

export const LEARN_COMMAND = 'kovo lab boot --learn-build-hosts --json'

/**
 * @param {RecordedBuildHosts} recorded `.kovo/lab.json` `buildHosts` @param {boolean} again `--learn-build-hosts`
 * @returns {BuildReach}
 */
export function buildReach(recorded, again) {
  const hosts = recorded.kind === 'recorded' ? recorded.hosts : []
  if (recorded.kind === 'recorded' && !again) return { kind: 'locked', hosts }
  const own = Object.values(networkInterfaces()).flatMap(addresses => addresses ?? [])
  return { kind: 'learn', hosts, hostAddresses: own.map(a => a.address) }
}

/**
 * Once the builds ended: record what a learning build reached beyond what its gate allowed anyway.
 * @param {string} repo host path @param {BuildReach} reach
 * @param {{ allow: string[], reached: ReachedHosts, completed: boolean }} built `allow`: the gate's own allow list;
 *   `completed`: every image was built @returns {BuildHostsReport}
 */
export function settleBuildHosts(repo, reach, { allow, reached, completed }) {
  if (reach.kind === 'locked') return { kind: 'locked', hosts: reach.hosts }
  if (reached.kind === 'unread')
    return { kind: 'unrecorded', message: 'Kovo could not read which hosts the image build used, so it recorded none.' }
  const learned = reached.hosts.filter(h => !allow.includes(h) && isHostName(h))
  const hosts = [...new Set([...reach.hosts, ...learned])].sort()
  const written = recordBuildHosts(repo, hosts)
  if (written.kind === 'failed') {
    const used = learned.length === 0 ? '' : ` (${learned.join(', ')})`
    return { kind: 'unrecorded', message: `Kovo could not record the hosts the image build used${used}: ${written.reason}` }
  }
  const found =
    learned.length === 0
      ? 'Kovo learned that the image build uses no host beyond those it may already reach'
      : `Kovo learned the hosts the image build uses: ${learned.join(', ')}`
  const short = completed
    ? ''
    : ` The build failed first, so the list may be incomplete: once its error is fixed, run \`${LEARN_COMMAND}\` to learn the rest.`
  const message = `${found}. It wrote \`buildHosts\` in .kovo/lab.json, and later builds are locked to that list.${short}`
  return { kind: 'learned', learned, hosts, message }
}

/** The line about build hosts a boot's message ends with ('' when nothing was learned). @param {BuildHostsReport} report */
export function buildHostsNote(report) {
  switch (report.kind) {
    case 'not_built':
    case 'locked':
      return ''
    case 'learned':
    case 'unrecorded':
      return ` ${report.message}`
    default:
      throw new Error(`unexpected build hosts report ${JSON.stringify(report)}`)
  }
}
