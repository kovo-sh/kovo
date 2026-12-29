// Services that share a named volume. While Docker creates a container it fills an empty volume from the image's folder at that
// place, and Compose creates containers side by side: two that fill the same volume get in each other's way, and Docker refuses one
// of them ("file exists"). So before a start Kovo creates the containers that share a volume one after another, all but the last,
// which `compose up` creates with the rest (`createApart`). A volume that a container already mounts was filled when that one was
// created, so a start of a lab that has its containers costs one question to Docker. Compose has a setting for how much it does at
// once (`--parallel`), but 2.24.4 creates containers side by side whatever it says.
//
// Should it happen all the same, the volume may hold only a part of the files, and Docker never fills one that is not empty. So
// Kovo removes it before its second try (`emptyAgain`). It held nothing when the start began.
import { TRUST_SERVICE } from './lab-egress.mjs'
import { LAB_PROBE_PAUSE_MS } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ services?: Record<string, any>, volumes?: Record<string, any> }} VolumeModel normalized compose model
 * @typedef {(service: string) => string[]} Needs what a service depends on, also by what Kovo adds
 */

/** The volumes Docker would fill for more than one service, as the engine names them. @param {string} project @param {VolumeModel} model */
function sharedVolumes(project, model) {
  /** @type {Map<string, Set<string>>} */
  const users = new Map()
  for (const [service, { volumes }] of Object.entries(model.services ?? {}))
    for (const mount of volumes ?? []) {
      if (mount.type !== 'volume' || !mount.source || mount.volume?.nocopy === true) continue
      const name = model.volumes?.[mount.source]?.name ?? `${project}_${mount.source}`
      users.set(name, (users.get(name) ?? new Set()).add(service))
    }
  // Kovo's own certificates: no image has a folder there.
  return new Map([...users].filter(([, services]) => services.size > 1 && !services.has(TRUST_SERVICE)))
}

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
 * Create the containers that share a volume no container mounts yet one after another, all but the last of each volume. One that
 * Docker refuses is not told here: the `up` that follows meets the same, and its failure is diagnosed.
 * @param {LabEngine} engine
 * @param {{ project: string, model: VolumeModel, needs: Needs, starting: string[], create: (names: string[]) => Promise<unknown> }} start
 *   `starting`: the services this start brings up; `create`: makes the containers of these and starts none. It gets all that a
 *   service depends on too: one that shares a network or has a link needs the other container, and Compose 2.26 makes a container
 *   anew that it made without one of them
 */
export async function createApart(engine, { project, model, needs, starting, create }) {
  const shared = sharedVolumes(project, model)
  if (shared.size === 0) return
  const filters = [...shared.keys()].flatMap(name => ['--filter', `volume=${name}`])
  const listed = await engine.docker(['ps', '-a', '--no-trunc', ...filters, '--format', '{{.Mounts}}'])
  // Without an answer each may be empty.
  const mounted = new Set(listed.code === 0 ? listed.stdout.split(/[\s,]+/) : [])
  const empty = [...shared].filter(([name]) => !mounted.has(name)).map(([, services]) => services)
  const left = new Set(starting)
  for (const name of inOrder(needs, [...starting].sort())) {
    const meetsAnother = empty.some(users => users.has(name) && [...users].some(other => other !== name && left.has(other)))
    if (!left.has(name) || !meetsAnother) continue
    const names = inOrder(needs, [name]).filter(needed => starting.includes(needed))
    await create(names)
    for (const created of names) left.delete(created)
  }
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
 * Remove a volume that containers collided in, with the containers created for it. None of them ever ran, and Docker itself keeps
 * a volume that any other container uses. Compose gives up at the first refusal while Docker still fills the volume for another
 * container, and until that is done Docker keeps it too.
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
