// The volumes `kovo lab down` deletes. Compose labels the named volumes it creates with the lab's project, but an
// image's anonymous volume (e.g. a database's data directory) carries no project label, and once a later boot recreates
// the container, compose mounts that volume into the new container by name, so `docker rm -v` no longer removes it.
// Down therefore reads which volumes the lab's containers mount before removing them, and afterwards deletes those
// that are left unused and anonymous, beside every volume labelled with the lab's project. A volume the lab only
// borrowed (an external named volume) is never anonymous and never carries the lab's label, so it is kept.
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ kind: 'read', names: string[] } | { kind: 'failed', reason: string }} VolumeNames
 */

const ANONYMOUS_LABEL = 'com.docker.volume.anonymous'
const words = text => text.split(/\s+/).filter(Boolean)

/**
 * The volume names the given containers mount (read before they are removed).
 * @param {LabEngine} engine @param {string[]} containers container ids @returns {Promise<VolumeNames>}
 */
export async function mountedVolumes(engine, containers) {
  if (containers.length === 0) return { kind: 'read', names: [] }
  const res = await engine.docker(['inspect', '--format', '{{json .Mounts}}', ...containers])
  if (res.code !== 0) return { kind: 'failed', reason: `Could not read the lab's container mounts: ${lastLine(res)}` }
  const names = new Set()
  for (const line of res.stdout.split('\n').filter(l => l.trim() !== '')) {
    const mounts = JSON.parse(line)
    for (const m of Array.isArray(mounts) ? mounts : [])
      if (m?.Type === 'volume' && typeof m.Name === 'string' && m.Name !== '') names.add(m.Name)
  }
  return { kind: 'read', names: [...names].sort() }
}

/**
 * Every volume of the lab to delete once its containers are gone: those labelled with its project, and those it
 * mounted (`mountedVolumes`) that are now unused and anonymous.
 * @param {LabEngine} engine @param {string} project @param {string[]} mounted @returns {Promise<VolumeNames>}
 */
export async function labVolumes(engine, project, mounted) {
  const labelled = await engine.docker(['volume', 'ls', '-q', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (labelled.code !== 0) return { kind: 'failed', reason: `Could not list the lab's volumes: ${lastLine(labelled)}` }
  const names = new Set(words(labelled.stdout))
  if (mounted.length > 0) {
    const orphans = await engine.docker([
      'volume', 'ls', '-q', '--filter', 'dangling=true', '--filter', `label=${ANONYMOUS_LABEL}`,
    ])
    if (orphans.code !== 0)
      return { kind: 'failed', reason: `Could not list the lab's unused volumes: ${lastLine(orphans)}` }
    for (const name of words(orphans.stdout)) if (mounted.includes(name)) names.add(name)
  }
  return { kind: 'read', names: [...names].sort() }
}
