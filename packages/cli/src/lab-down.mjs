// `kovo lab down` and the labs part of `kovo uninstall`: remove a lab's containers, networks, volumes and records.
import { randomUUID } from 'node:crypto'
import { existsSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { buildCacheProjects, removeLabBuilder } from './lab-build.mjs'
import { removeLabCa } from './lab-ca.mjs'
import { endLabCopy } from './lab-copy.mjs'
import { mayHaveGate, takeLabOut } from './lab-copy-gate.mjs'
import { letLabsGoOn } from './lab-copy-leftovers.mjs'
import { labVolumes, mountedVolumes } from './lab-down-volumes.mjs'
import { LAB_PROJECT_PREFIX, RELAY_LABEL } from './lab-engine.mjs'
import { removeLabExt } from './lab-ext-state.mjs'
import { clearStoppedByUser, dropHeld, forgetStart } from './lab-folders.mjs'
import { kovoContainer, lastLine, leaveLabNetworks, PROJECT_LABEL } from './lab-network.mjs'
import { readLabRecord, recordPath } from './lab-record.mjs'
import { takeOffStartList } from './lab-start-list.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-register.mjs').LabRpc} LabRpc
 * @typedef {{ kind: 'down', project: string, removed: string[] } | { kind: 'failed', project: string, reason: string }} LabDownResult
 */

/** This lab's data was deleted, and Kovo's server still holds the sessions that went with it. */
const sessionsEnded = (/** @type {string} */ home, /** @type {string} */ project) => join(home, 'labs', `${project}.sessions-ended`)

/**
 * Let Kovo's server forget the sessions of the project's accounts, when the lab's data was deleted since it last did. `kovo lab down`
 * calls it when the server runs, and every start of the lab before anybody can use a session again.
 * @param {LabRpc} rpc @param {string} home @param {string} project the lab's compose project @param {string} projectId the Kovo project
 * @returns {Promise<{ kind: 'done', sessions: number } | { kind: 'failed', reason: string }>} `sessions`: how many it held
 */
export async function forgetEndedSessions(rpc, home, project, projectId) {
  if (!existsSync(sessionsEnded(home, project))) return { kind: 'done', sessions: 0 }
  let answer
  try {
    answer = await rpc('forgetLabSessions', { requestId: randomUUID(), projectId })
  } catch (error) {
    if (isQuestion(error)) throw error
    const why = String(/** @type {any} */ (error)?.message ?? error)
    return { kind: 'failed', reason: `The Kovo server did not forget the sessions that ended with the lab's old data: ${why}` }
  }
  rmSync(sessionsEnded(home, project), { force: true })
  return { kind: 'done', sessions: answer?.sessions ?? 0 }
}

/**
 * Remove one lab: detach the Kovo server from its networks, then delete every container, network and volume
 * labelled with the lab's compose project, the anonymous volumes its containers mounted, the records of its fakes, and
 * the lab's CA. Works from engine labels alone, so it never re-reads a compose file.
 * @param {LabEngine} engine @param {string} home @param {string} project a `kovo-lab-*` compose project
 * @param {import('./lab-build.mjs').BuildCacheFate} buildCache `keep`: the next boot's image build reuses finished steps
 * @returns {Promise<LabDownResult>}
 */
export async function labDown(engine, home, project, buildCache) {
  if (!project.startsWith(LAB_PROJECT_PREFIX))
    return { kind: 'failed', project, reason: `${project} is not a Kovo lab.` }
  const removed = []
  // Kovo's Docker may just be starting this lab again. A container that is removed never starts, so a failure here holds up nothing.
  await takeOffStartList(engine, project)
  // Should a later step fail, the lab stays, and must not stand still. When this fails, the removal says what is wrong.
  if (mayHaveGate(home)) await letLabsGoOn(engine.docker, [project])
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'found') {
    const left = await leaveLabNetworks(engine, kovo.id, project)
    if (left.kind === 'failed') return { kind: 'failed', project, reason: left.reason }
  }
  const builder = await removeLabBuilder(engine, project, buildCache)
  if (builder.kind === 'failed') return { kind: 'failed', project, reason: builder.reason }
  if (builder.cache) removed.push('build cache')
  // Before the first container goes: some apps keep their data in one.
  writeFileDurable(sessionsEnded(home, project), '', 0o600)
  const filter = `label=${PROJECT_LABEL}=${project}`
  let mounted = /** @type {string[]} */ ([])
  let copies = /** @type {import('./lab-copy-gate.mjs').LabOut} */ ({ kind: 'off' })
  for (const [what, list, remove] of [
    // The port relays first: they are not compose containers, and outliving the lab they keep its port open.
    ['port relay', ['ps', '-aq', '--filter', `label=${RELAY_LABEL}=${project}`], ['rm', '-f']],
    ['container', ['ps', '-aq', '--filter', filter], ['rm', '-f', '-v']],
    ['network', ['network', 'ls', '-q', '--filter', filter], ['network', 'rm']],
    ['volume', null, ['volume', 'rm', '-f']],
  ]) {
    if (what === 'volume') {
      // After the containers: a gate that still works on this lab then has nothing to wait for. Before the volumes: a container of
      // the gate's own may hold them until it lets go. A copy that it could not remove keeps none of them, so they go all the same.
      copies = await takeLabOut(engine, home, project)
      if (copies.kind === 'held') return { kind: 'failed', project, reason: copies.reason }
    }
    // Volumes: the lab's labelled ones plus the anonymous ones its containers mounted (`lab-down-volumes.mjs`).
    const found = list === null ? await labVolumes(engine, project, mounted) : await listIds(engine, list)
    if (found.kind === 'failed') return { kind: 'failed', project, reason: `Could not list the lab's ${what}s: ${found.reason}` }
    const ids = found.names
    if (what === 'container') {
      const mounts = await mountedVolumes(engine, ids)
      if (mounts.kind === 'failed') return { kind: 'failed', project, reason: mounts.reason }
      mounted = mounts.names
    }
    if (ids.length === 0) continue
    const res = await engine.docker([...remove, ...ids])
    if (res.code !== 0)
      return {
        kind: 'failed',
        project,
        reason: `Could not remove the lab's ${what}s: ${lastLine(res)}`,
      }
    if (what === 'container') dropHeld(home, project, ids)
    removed.push(`${ids.length} ${what}(s)`)
  }
  if (copies.kind === 'failed') return { kind: 'failed', project, reason: copies.reason }
  if (kovo.kind === 'found') {
    const records = await removeLabExt(engine, kovo.id, project, readLabRecord(home, project)?.projectId ?? null)
    if (records.kind === 'failed') return { kind: 'failed', project, reason: records.reason }
  }
  endLabCopy(home, project)
  // The record goes first: one without a start record is that of an older Kovo.
  rmSync(recordPath(home, project), { force: true })
  forgetStart(home, project)
  clearStoppedByUser(home, project)
  removeLabCa(home, project)
  return { kind: 'down', project, removed }
}

/** @param {LabEngine} engine @param {string[]} list a `docker … -q` listing @returns {Promise<import('./lab-down-volumes.mjs').VolumeNames>} */
async function listIds(engine, list) {
  const res = await engine.docker(list)
  return res.code === 0 ? { kind: 'read', names: res.stdout.split(/\s+/).filter(Boolean) } : { kind: 'failed', reason: lastLine(res) }
}

/**
 * Remove every CLI-booted lab on the engine (`kovo uninstall`), and the build caches of labs taken down before.
 * @param {LabEngine} engine @param {string} home @returns {Promise<LabDownResult[]>}
 */
export async function labDownAll(engine, home) {
  const projects = new Set()
  for (const [list, label] of [
    [['ps', '-a'], PROJECT_LABEL],
    [['network', 'ls'], PROJECT_LABEL],
    [['volume', 'ls'], PROJECT_LABEL],
    [['ps', '-a'], RELAY_LABEL],
  ]) {
    const res = await engine.docker([...list, '--filter', `label=${label}`, '--format', `{{.Label "${label}"}}`])
    if (res.code !== 0)
      return [
        {
          kind: 'failed',
          project: LAB_PROJECT_PREFIX,
          reason: `Could not list labs: ${lastLine(res)}`,
        },
      ]
    for (const name of res.stdout.split(/\s+/))
      if (name.startsWith(LAB_PROJECT_PREFIX)) projects.add(name)
  }
  const cached = await buildCacheProjects(engine, LAB_PROJECT_PREFIX)
  if (cached.kind === 'failed') return [{ kind: 'failed', project: LAB_PROJECT_PREFIX, reason: cached.reason }]
  for (const project of cached.projects) projects.add(project)
  const results = []
  for (const project of [...projects].sort()) results.push(await labDown(engine, home, project, 'remove'))
  return results
}
