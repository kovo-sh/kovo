/**
 * SANDBOX-RULE mount admission (`layer: runtime`): what `--mount` and `--volume` may name. A bind never exposes a
 * container-engine control socket (or a directory that contains one), and a volume reader
 * ({@link checkReadOnlyVolumeMount}) mounts named volumes `readonly` and nothing else.
 */
import { posix } from 'node:path'

/** Well-known engine control sockets; a bind of the socket or any ancestor directory exposes the daemon. */
const ENGINE_SOCKET_PATHS = [
  '/var/run/docker.sock',
  '/run/docker.sock',
  '/run/podman/podman.sock',
  '/var/run/podman/podman.sock',
  '/run/containerd/containerd.sock',
  '/var/run/containerd/containerd.sock',
  '/run/user/0/docker.sock',
  '/var/run/user/0/docker.sock',
  '/run/docker/containerd/containerd.sock',
  '/var/run/docker/containerd/containerd.sock',
]

const ENGINE_SOCKET_ANCESTORS: ReadonlySet<string> = new Set(
  ENGINE_SOCKET_PATHS.flatMap(path => {
    const ancestors: string[] = []
    for (let dir = posix.dirname(path); ; dir = posix.dirname(dir)) {
      ancestors.push(dir)
      if (dir === '/') return ancestors
    }
  }),
)

function checkBindSource(source: string): string | null {
  if (!source.startsWith('/') || source.includes('\0')) {
    return `bind source "${source}" must be an absolute host path`
  }
  const segments = source.split('/').filter(segment => segment !== '')
  if (segments.some(segment => segment === '..' || segment === '.')) {
    return `bind source "${source}" must be normalised`
  }
  const normalised = `/${segments.join('/')}`
  // Rootless engines keep their socket in `$XDG_RUNTIME_DIR` (`/run/user/<uid>`); `.docker` holds Desktop sockets.
  if (
    segments.some(segment => segment.endsWith('.sock') || segment === '.docker') ||
    ENGINE_SOCKET_ANCESTORS.has(normalised) ||
    /^\/(?:var\/)?run\/user\/\d+(?:\/podman(?:\/.*)?)?$/.test(normalised)
  ) {
    return `bind source "${source}" exposes a container-engine socket`
  }
  return null
}

/** Allowlisted `--mount` keys -> canonical field; engine aliases of one field share a canonical key. */
const MOUNT_KEYS: ReadonlyMap<string, string> = new Map([
  ['type', 'type'],
  ['source', 'source'],
  ['src', 'source'],
  ['target', 'target'],
  ['destination', 'target'],
  ['dst', 'target'],
  ['readonly', 'readonly'],
  ['ro', 'readonly'],
  ['volume-subpath', 'volume-subpath'],
  ['tmpfs-size', 'tmpfs-size'],
  ['tmpfs-mode', 'tmpfs-mode'],
  ['relabel', 'relabel'],
])

/** The canonical fields of a `--mount` value, or why it is refused. */
function mountFields(spec: string): ReadonlyMap<string, string> | string {
  if (spec.includes('"')) return 'quoted --mount fields are not allowlisted'
  const fields = new Map<string, string>()
  for (const field of spec.split(',')) {
    const eq = field.indexOf('=')
    const key = (eq < 0 ? field : field.slice(0, eq)).trim().toLowerCase()
    const canonical = MOUNT_KEYS.get(key)
    if (canonical === undefined) return `--mount option "${key}" is not allowlisted`
    // `source=/ok,src=/docker.sock`: which alias the engine honours is not ours to guess, so any repeat fails closed.
    if (fields.has(canonical)) return `--mount field "${canonical}" is repeated (as "${key}")`
    fields.set(canonical, eq < 0 ? '' : field.slice(eq + 1))
  }
  return fields
}

/** `--mount` value check: `null` for a volume, a tmpfs or a bind that exposes no engine socket. */
export function checkMount(spec: string): string | null {
  const fields = mountFields(spec)
  if (typeof fields === 'string') return fields
  const type = fields.get('type') ?? 'volume'
  const relabel = fields.get('relabel')
  if (relabel !== undefined && (relabel !== 'private' || type !== 'bind')) {
    return `--mount relabel "${relabel}" is only allowlisted as relabel=private on a bind mount`
  }
  if (type === 'volume' || type === 'tmpfs') return null
  if (type !== 'bind') return `--mount type "${type}" is not allowlisted`
  const source = fields.get('source')
  return source === undefined ? 'bind --mount without a source' : checkBindSource(source)
}

const VOLUME_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]+$/

/** `--mount` value check of a volume reader: `null` for exactly one named volume, mounted `readonly`. */
export function checkReadOnlyVolumeMount(spec: string): string | null {
  const fields = mountFields(spec)
  if (typeof fields === 'string') return fields
  const readOnly = fields.get('readonly')
  return fields.get('type') === 'volume' &&
    VOLUME_NAME.test(fields.get('source') ?? '') &&
    (readOnly === '' || readOnly === 'true') &&
    fields.has('target') &&
    fields.size === 4 // these and no other option
    ? null
    : `--mount "${spec}" is not a named volume mounted readonly`
}

/** `--volume` value check. */
export function checkVolume(spec: string): string | null {
  const parts = spec.split(':')
  if (parts.length === 1)
    return spec.startsWith('/') ? null : `volume "${spec}" must target an absolute path`
  const [source = '', target, mode, ...rest] = parts
  if (rest.length > 0 || !target?.startsWith('/')) return `malformed volume spec "${spec}"`
  if (mode !== undefined && mode !== 'ro' && mode !== 'rw')
    return `volume mode "${mode}" is not allowlisted`
  return VOLUME_NAME.test(source) ? null : checkBindSource(source)
}
