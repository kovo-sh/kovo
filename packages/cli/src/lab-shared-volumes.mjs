// Services that share a named volume. While Docker creates a container it fills an empty volume from the image's folder at that
// place, and Compose creates containers side by side: two that fill the same volume get in each other's way, and Docker refuses one
// of them ("file exists"). So before a start Kovo creates the containers that share a volume one after another, all but the last,
// which `compose up` creates with the rest (`createApart`). A volume that a container already mounts was filled when that one was
// created, so a start of a lab that has its containers costs one question to Docker. Compose has a setting for how much it does at
// once (`--parallel`), but 2.24.4 creates containers side by side whatever it says.
//
// Should it happen all the same, the volume may hold only a part of the files, and Docker never fills one that is not empty. So
// Kovo removes it before its second try (`emptyAgain`). It held nothing when the start began.
//
// A creation can also fail for another reason half way through the files, for example when the disk is full. A start after that would
// find the volume filled and run the lab on a part of its files, so the start ends there and the volume goes too. Only one that this
// start made: what was there before can be the data of the lab.
import { TRUST_SERVICE } from './lab-egress.mjs'
import { LAB_PROBE_PAUSE_MS } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ services?: Record<string, any>, volumes?: Record<string, any> }} VolumeModel normalized compose model
 * @typedef {(service: string) => string[]} Needs what a service depends on, also by what Kovo adds
 * @typedef {import('./lab-egress.mjs').LabComposeResult} LabComposeResult
 * @typedef {{ kind: 'created' } | { kind: 'failed', up: LabComposeResult, filling: string[] }} CreatedApart `up`: the call that failed;
 *   `filling`: the volumes new in this start that it may have filled in part
 */

/**
 * The services that Docker would fill each volume for, by the name the engine gives it.
 * @param {string} project @param {VolumeModel} model
 */
function filledVolumes(project, model) {
  /** @type {Map<string, Set<string>>} */
  const users = new Map()
  for (const [service, { volumes }] of Object.entries(model.services ?? {}))
    for (const mount of volumes ?? []) {
      if (mount.type !== 'volume' || !mount.source || mount.volume?.nocopy === true) continue
      const name = model.volumes?.[mount.source]?.name ?? `${project}_${mount.source}`
      users.set(name, (users.get(name) ?? new Set()).add(service))
    }
  // Kovo's own certificates: no image has a folder there.
  return new Map([...users].filter(([, services]) => !services.has(TRUST_SERVICE)))
}

/** Those it would fill for more than one. @param {string} project @param {VolumeModel} model */
const sharedVolumes = (project, model) => new Map([...filledVolumes(project, model)].filter(([, services]) => services.size > 1))

/** @param {LabEngine} engine */
const listVolumes = engine => engine.docker(['volume', 'ls', '-q'])
/** @param {{ stdout: string }} listed */
const namesIn = listed => new Set(listed.stdout.split(/\s+/))

/** `names` and all they depend on, each after what it depends on. @param {Needs} needs @param {string[]} names @returns {string[]} */
function inOrder(needs, names) {
  const begun = new Set()
  const ordered = new Set()
  const add = (/** @type {string} */ name) => {
    if (begun.has(name)) return
    begun.add(name)
    for (const needed of [...needs(name)].sort()) add(needed)
    ordered.add(name)
  }
  for (const name of names) add(name)
  return [...ordered]
}

/**
 * Create the containers that share a volume no container mounts yet one after another, all but the last of each volume. The first
 * failure ends it.
 * @param {LabEngine} engine
 * @param {{ project: string, model: VolumeModel, needs: Needs, starting: string[],
 *   create: (names: string[]) => Promise<LabComposeResult> }} start
 *   `starting`: the services this start brings up; `create`: makes the containers of these and starts none. It gets all that a
 *   service depends on too: one that shares a network or has a link needs the other container, and Compose 2.26 makes a container
 *   anew that it made without one of them
 * @returns {Promise<CreatedApart>}
 */
export async function createApart(engine, { project, model, needs, starting, create }) {
  const shared = sharedVolumes(project, model)
  if (shared.size === 0) return { kind: 'created' }
  const filters = [...shared.keys()].flatMap(name => ['--filter', `volume=${name}`])
  const listed = await engine.docker(['ps', '-a', '--no-trunc', ...filters, '--format', '{{.Mounts}}'])
  // Without an answer each may be empty.
  const mounted = new Set(listed.code === 0 ? listed.stdout.split(/[\s,]+/) : [])
  const empty = [...shared].filter(([name]) => !mounted.has(name)).map(([, services]) => services)
  const left = new Set(starting)
  /** @type {Set<string> | null} the volumes from before this start */
  let before = null
  for (const name of inOrder(needs, [...starting].sort())) {
    const meetsAnother = empty.some(users => users.has(name) && [...users].some(other => other !== name && left.has(other)))
    if (!left.has(name) || !meetsAnother) continue
    const names = inOrder(needs, [name]).filter(needed => starting.includes(needed))
    if (before === null) {
      const volumes = await listVolumes(engine)
      // Which volumes hold data of the lab must be known before Docker can fail to fill one.
      if (volumes.code !== 0) return { kind: 'failed', up: { ...volumes, refused: { kind: 'none', port: null } }, filling: [] }
      before = namesIn(volumes)
    }
    const up = await create(names)
    if (up.code !== 0) return { kind: 'failed', up, filling: await fillingNow(engine, { project, model, names, left, starting, before }) }
    for (const created of names) left.delete(created)
  }
  return { kind: 'created' }
}

/**
 * The volumes that a failed creation of `names` may have filled in part. Not those of a container created before it: they are whole.
 * @param {LabEngine} engine @param {{ project: string, model: VolumeModel, names: string[], left: Set<string>, starting: string[],
 *   before: Set<string> }} failed `left`: the services without a container yet @returns {Promise<string[]>}
 */
async function fillingNow(engine, { project, model, names, left, starting, before }) {
  const listed = await listVolumes(engine)
  const there = listed.code === 0 ? namesIn(listed) : null
  return [...filledVolumes(project, model)].flatMap(([volume, services]) => {
    const whole = starting.some(name => !left.has(name) && services.has(name))
    const made = !before.has(volume) && (there === null || there.has(volume))
    return made && !whole && names.some(name => services.has(name)) ? [volume] : []
  })
}

/** A path in a volume that Docker could not make since it is there: the other container made it. */
const IN_VOLUME = /\/volumes\/([^/\s]+)\/_data\b.*\bfile exists\b/

/**
 * The volume that two containers were filling at once when Docker refused one of them, null when it was refused for something else.
 * @param {string} project @param {VolumeModel} model @param {string} error Docker's own, before anything in it is hidden
 * @returns {string | null}
 */
export function collidedVolume(project, model, error) {
  const name = IN_VOLUME.exec(error)?.[1]
  return name !== undefined && sharedVolumes(project, model).has(name) ? name : null
}

/**
 * Remove a volume that a failed creation may have filled in part, with the containers created for it. None of them ever ran, and
 * Docker itself keeps a volume that any other container uses. Compose gives up at the first refusal while Docker still fills the
 * volume for another container, and until that is done Docker keeps it too.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine @param {string} volume
 * @param {number} deadline the lab's own @returns {Promise<boolean>} false: it is still there
 */
export async function emptyAgain(ctx, engine, volume, deadline) {
  for (;;) {
    const listed = await engine.docker(['ps', '-a', '--filter', `volume=${volume}`, '--format', '{{.ID}} {{.State}}'])
    if (listed.code !== 0) return false
    const containers = listed.stdout.split('\n').filter(Boolean).map(line => line.trim().split(' '))
    if (containers.some(([, state]) => state !== 'created')) return false
    if (containers.length > 0) await engine.docker(['rm', '--volumes', ...containers.map(([id]) => id)])
    if ((await engine.docker(['volume', 'rm', volume])).code === 0) return true
    if (ctx.now() >= deadline) return false
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
}

/** What a failed start adds about the volumes it could not remove; empty when there are none. @param {string[]} volumes */
export function halfFilledNote(volumes) {
  if (volumes.length === 0) return ''
  const which = `${volumes.length === 1 ? 'the new volume' : 'the new volumes'} ${volumes.join(', ')}`
  return (
    ` Kovo could not remove ${which}, which may hold only a part of the files of the image. Before you boot again, run ` +
    "`kovo lab down --json` (it deletes the lab's data)."
  )
}
