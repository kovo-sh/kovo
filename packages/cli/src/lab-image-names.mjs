// The names of the images in a lab. `docker compose build` gives an image the name the lab file has under `image:` (and every
// name in `build.tags`), so on a Docker the user already had it would take their own `myapp:latest` away from their image.
// Kovo's overrides therefore name every image it builds after the lab: `<lab project>-<service>`, as Compose does for a
// service without `image:`.
//
//   build      each built service gets the lab's name, no `build.tags`, and Kovo's copy of its Dockerfile (`lab-build-folder.mjs`)
//   up         the services that use a built image, by `build:` or only by the same `image:`, run it under the lab's name and
//              never pull it (no registry has it)
//   the rest   a service with only `image:` uses what is there; Compose pulls what is missing, also when the lab file asks
//              for a newer one on every start (`pull_policy: always`), and Kovo records those pulls as its own
//   restore    `kovo lab restore` starts what the boot recorded; a lab an older Kovo booted keeps its old names until its
//              next boot
import { createHash } from 'node:crypto'
import { engineImage, imageKey } from './lab-base-images.mjs'
import { recordPulledImage } from './stack-files.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ services: Record<string, any> }} LabModel normalized compose model
 * @typedef {Record<string, string>} LabImageNames per service that runs an image this lab builds: the lab's name for it
 */

/** What Compose takes as part of an image name; a service name may also hold capitals or end in `_`. */
const NAME_PART = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/
/** The pull policies that leave an image that is there alone. */
const KEEPS_IMAGE = new Set([undefined, null, '', 'missing', 'if_not_present', 'never'])
/** Stands for the YAML tag that drops what the lab file has, where an override could only add; no JSON string holds it unescaped. */
const DROPPED = '\u0000dropped'

/** @param {string} project @param {string} service */
function ownName(project, service) {
  if (NAME_PART.test(service)) return `${project}-${service}`
  const slug = service.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'svc'
  return `${project}-${slug}-${createHash('sha256').update(service).digest('hex').slice(0, 8)}`
}

/**
 * Services the lab file gives one `image:` name share one image, as Compose does it: named after the first that builds it.
 * @param {LabModel} model the lab file's @param {string} project @returns {LabImageNames}
 */
export function labImageNames(model, project) {
  const services = Object.entries(model.services).sort(([a], [b]) => (a < b ? -1 : 1))
  /** @type {Map<string, string>} */
  const byImage = new Map()
  for (const [name, { build, image }] of services)
    if (build && image && !byImage.has(imageKey(image))) byImage.set(imageKey(image), ownName(project, name))
  /** @type {LabImageNames} */
  const names = {}
  for (const [name, { build, image }] of services) {
    const own = image ? byImage.get(imageKey(image)) : build ? ownName(project, name) : undefined
    if (own !== undefined) names[name] = own
  }
  return names
}

/**
 * The `docker compose build` override: the lab's image names and Dockerfiles, added to the base images' build contexts.
 * @param {string | null} contexts `stageBaseImages` JSON @param {LabModel} model @param {LabImageNames} names
 * @param {Record<string, string>} dockerfiles per service: the path of the one to build from instead (`stageBuildFolders`)
 * @returns {string} YAML
 */
export function labBuildOverride(contexts, model, names, dockerfiles) {
  const doc = contexts === null ? { services: {} } : JSON.parse(contexts)
  for (const [name, { build }] of Object.entries(model.services)) {
    if (!build) continue
    const own = (doc.services[name] ??= {})
    own.image = names[name]
    if (build.tags?.length > 0) own.build = { ...own.build, tags: DROPPED }
    const dockerfile = dockerfiles[name]
    if (dockerfile === undefined) continue
    // Compose fills in `$` variables in an override too, and refuses a Dockerfile given both as a path and as text.
    own.build = { ...own.build, dockerfile: dockerfile.replaceAll('$', '$$$$') }
    if (build.dockerfile_inline !== undefined) own.build.dockerfile_inline = DROPPED
  }
  return JSON.stringify(doc).replaceAll(JSON.stringify(DROPPED), '!reset []')
}

/**
 * Add the image each service runs to the `up` override. @param {string} aliases override JSON @param {LabModel} model
 * @param {LabImageNames} names @returns {string}
 */
export function withLabImages(aliases, model, names) {
  const doc = JSON.parse(aliases)
  doc.services ??= {}
  for (const [name, { pull_policy: policy }] of Object.entries(model.services)) {
    if (names[name] !== undefined) doc.services[name] = { ...doc.services[name], image: names[name], pull_policy: 'never' }
    else if (!KEEPS_IMAGE.has(policy)) doc.services[name] = { ...doc.services[name], pull_policy: 'missing' }
  }
  return JSON.stringify(doc)
}

/**
 * Bring the images of a recorded `up` override in line with the lab file of today, which may have changed since the boot.
 * @param {Record<string, any>} services the override's, changed in place @param {LabModel} model @param {string} project
 */
export function reviseLabImages(services, model, project) {
  const names = labImageNames(model, project)
  for (const [name, own] of Object.entries(services)) {
    // Gone from the lab file, or given another image there: the recorded one would hide that.
    if (names[name] !== undefined || !own.image?.startsWith(`${project}-`)) continue
    delete own.image
    delete own.pull_policy
  }
  for (const [name, { pull_policy: policy }] of Object.entries(model.services))
    if (services[name]?.image === undefined && !KEEPS_IMAGE.has(policy))
      services[name] = { ...services[name], pull_policy: 'missing' }
}

/**
 * Run `up`, then record as Kovo's what Compose pulled for the lab: the images that were missing before and are there now.
 * Also when it fails: a pull stays.
 * @template T @param {LabEngine} engine @param {string} home @param {LabModel} model the lab file's @param {() => Promise<T>} up
 * @returns {Promise<T>}
 */
export async function recordingPulls(engine, home, model, up) {
  const is = async (/** @type {string} */ ref, /** @type {string} */ kind) => (await engineImage(engine, ref)).kind === kind
  const missing = []
  for (const ref of new Set(Object.values(model.services).map(s => s.image).filter(Boolean)))
    if (await is(ref, 'missing')) missing.push(ref)
  try {
    return await up()
  } finally {
    for (const ref of missing) if (await is(ref, 'present')) recordPulledImage(home, ref)
  }
}
