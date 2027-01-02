// Image references: which registry one names, and the one short name for every spelling of it. `lab-base-images.mjs` plans and gets
// the images themselves.

export const DOCKER_HUB = 'docker.io'
/** Image reference grammar pieces (distribution `reference`): host[:port], path components, tag, digest. */
const DOMAIN = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?$/
const PATH_COMPONENT = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/
const TAG = /^[\w][\w.-]{0,127}$/
export const DIGEST = /^[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}$/

/**
 * A pullable image reference: its registry and the short name BuildKit looks named contexts up by
 * (`reference.FamiliarString`, `:latest` trimmed); null for text that is not one.
 * @param {string} ref @returns {{ registry: string, key: string } | null}
 */
export function parseImageRef(ref) {
  const at = ref.indexOf('@')
  const digest = at === -1 ? null : ref.slice(at + 1)
  const named = at === -1 ? ref : ref.slice(0, at)
  const slash = named.lastIndexOf('/')
  const colon = named.lastIndexOf(':')
  const tag = colon > slash ? named.slice(colon + 1) : null
  const name = colon > slash ? named.slice(0, colon) : named
  const first = name.split('/')[0]
  const domained = name.includes('/') && (first.includes('.') || first.includes(':') || first === 'localhost')
  const path = domained ? name.slice(first.length + 1) : name
  if (domained && !DOMAIN.test(first)) return null
  if (!path.split('/').every(c => PATH_COMPONENT.test(c))) return null
  if ((tag !== null && !TAG.test(tag)) || (digest !== null && !DIGEST.test(digest))) return null
  const registry = !domained || first === 'index.docker.io' ? DOCKER_HUB : first
  const short =
    registry === DOCKER_HUB ? (/^library\/[^/]+$/.test(path) ? path.slice('library/'.length) : path) : `${first}/${path}`
  const full = `${short}${tag === null ? '' : `:${tag}`}${digest === null ? '' : `@${digest}`}`
  return { registry, key: digest === null && tag === 'latest' ? short : full }
}

/**
 * The reference to ask a registry itself about an image: Docker Hub answers at another host than the one in its names. Null for one
 * with a digest, or that Kovo cannot read. @param {string} ref @returns {string | null}
 */
export function registryRef(ref) {
  const parsed = parseImageRef(ref)
  if (parsed === null || parsed.key.includes('@')) return null
  const { registry, key } = parsed
  const tagged = key.slice(key.lastIndexOf('/') + 1).includes(':') ? key : `${key}:latest`
  return registry === DOCKER_HUB ? `registry-1.docker.io/${key.includes('/') ? '' : 'library/'}${tagged}` : tagged
}

/** One name for every spelling of an image reference (`app` is `docker.io/library/app:latest`). @param {string} ref */
export const imageKey = ref => parseImageRef(ref)?.key ?? ref
