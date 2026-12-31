/**
 * Where the target's sockets of one loopback proxy go (`layer: core`, pure): the live target itself, or the loopback
 * forwarder of ONE lab fork. Every check above the socket (scope, admission, custody, `Host`) reads the canonical URL
 * either way; the dial decides only which copy of the target answers.
 *
 * A fork copies a target on a loopback address, or it is a private copy the lab copy gate made (`src/domain/lab-copies.ts`)
 * of a lab `kovo lab boot` started. Such a lab has no loopback address: the server reaches it by its own name on the lab's
 * network. That name is the one other canonical origin a dial takes, and only for a fork that is a copy of the gate's.
 */
import { isCopyId, isLabName } from '../../../domain/lab-copies.ts'
import type { CopyId, LabName } from '../../../domain/lab-copies.ts'
import { secureLabAppOf } from './floor-and-load.ts'
import type { RuntimeForkDial } from './kovo-scan-runtime-http.ts'

export type { EgressUniverse } from '../ids/exchange-universe.ts'

/** The loopback address a fork's port is bound on. */
export type LoopbackBind = '127.0.0.1' | '::1'

/**
 * The address a fork whose live origin names loopback host `hostname` (URL form) listens on; `null`: no such host. It is
 * the host's own bind, never a resolution: a fork published as `localhost` is dialed at `127.0.0.1` without DNS.
 */
export function loopbackBindOf(hostname: string): LoopbackBind | null {
  switch (hostname) {
    case '127.0.0.1':
    case 'localhost':
      return '127.0.0.1'
    case '[::1]':
      return '::1'
    default:
      return null
  }
}

/** One lab fork's forwarder, and the one canonical origin it serves (its `ws:` / `wss:` upgrades included). */
export interface ForkTargetDial {
  readonly kind: 'fork_forwarder'
  readonly forkId: string
  /**
   * `http:` or `https:` on `127.0.0.1`, `[::1]` or `localhost`, on any port (the scheme's default one is unsaid); for a
   * copy of the lab copy gate, the `http:` origin of its lab.
   */
  readonly canonicalOrigin: string
  /** The forwarder under the canonical scheme: its host name is the one TLS checks the fork's certificate against. */
  readonly forwarderOrigin: string
  /** The canonical (and so the forwarder's) scheme: the forwarder relays bytes, so a TLS target's fork speaks TLS. */
  readonly scheme: 'http' | 'https'
  readonly physicalHost: LoopbackBind
  readonly physicalPort: number
}

export type LoopbackTargetDial = { readonly kind: 'canonical' } | ForkTargetDial

export const CANONICAL_TARGET_DIAL: LoopbackTargetDial = Object.freeze({ kind: 'canonical' })

interface LoopbackOrigin {
  readonly url: URL
  readonly scheme: ForkTargetDial['scheme']
  readonly bind: LoopbackBind
}

/** `raw` as an HTTP(S) origin on a loopback host; `null` when it is none. Its `url.port` is `''` on the scheme's default. */
function loopbackOriginOf(raw: string): LoopbackOrigin | null {
  if (!URL.canParse(raw)) return null
  const url = new URL(raw)
  const bind = loopbackBindOf(url.hostname)
  if (bind === null) return null
  if (url.protocol === 'http:') return { url, scheme: 'http', bind }
  return url.protocol === 'https:' ? { url, scheme: 'https', bind } : null
}

/** Every lab's compose project starts with this (`LAB_PROJECT_PREFIX`, `packages/cli/src/lab-network.mjs`). */
const LAB_PREFIX = 'kovo-lab-'

const isProjectHash = (part: string): boolean =>
  part.length === 8 && [...part].every(char => '0123456789abcdef'.includes(char))

/**
 * The lab `kovo lab boot` started whose app `origin` names, or `null`. Kovo names a container of a lab
 * `<app folder>-<8 hex digits>-<service>`, and its project `kovo-lab-<app folder>-<8 hex digits>` (`labAlias`,
 * `labProjectName`, `packages/cli/src/lab-engine.mjs`). A name that could be read in two ways is no lab. A lab's secure name
 * (`secureLabAppOf`) says the same two parts apart.
 */
export function installedLabOf(origin: string): LabName | null {
  const url = URL.parse(origin)
  if (url === null || url.protocol !== 'http:') return null
  const app = secureLabAppOf(url.hostname) ?? singleLabelLabAppOf(url.hostname)
  if (app === null) return null
  const lab = `${LAB_PREFIX}${app}`
  return isLabName(lab) ? lab : null
}

/** The `<app folder>-<8 hex digits>` of a container's one-label name, or `null`. */
function singleLabelLabAppOf(hostname: string): string | null {
  if (hostname.includes('.')) return null
  const parts = hostname.split('-')
  const [end, ...more] = parts.flatMap((part, at) =>
    at > 0 && at < parts.length - 1 && isProjectHash(part) ? [at] : [],
  )
  return end === undefined || more.length > 0 ? null : parts.slice(0, end + 1).join('-')
}

const COPY_FORK_PREFIX = 'kovo-copy-'
/** The fork id of a copy the lab copy gate made: its own id for the copy, which nobody else can guess. */
export const labCopyForkId = (copy: CopyId): string => `${COPY_FORK_PREFIX}${copy}`
/** Whether `forkId` names a copy the lab copy gate made. */
export const isLabCopyFork = (forkId: string): boolean =>
  forkId.startsWith(COPY_FORK_PREFIX) && isCopyId(forkId.slice(COPY_FORK_PREFIX.length))

/** What a fork copies: the socket its target listens on, or a lab, which has none on this host. */
type CanonicalTarget =
  | (LoopbackOrigin & { readonly kind: 'loopback' })
  | { readonly kind: 'installed_lab'; readonly url: URL; readonly scheme: 'http' }

function canonicalTargetOf({ canonicalOrigin, forkId }: RuntimeForkDial): CanonicalTarget | null {
  const loopback = loopbackOriginOf(canonicalOrigin)
  if (loopback !== null) return { kind: 'loopback', ...loopback }
  if (!isLabCopyFork(forkId) || installedLabOf(canonicalOrigin) === null) return null
  return { kind: 'installed_lab', url: new URL(canonicalOrigin), scheme: 'http' }
}

/** Whether a fork's forwarder could ever serve `origin`: a page there needs it before any fork is checked out. */
export const forkServableOrigin = (origin: string): boolean => loopbackOriginOf(origin) !== null

/**
 * `dial` as a validated, frozen target dial. A fork answers under its target's own scheme and host name
 * (`lab-fork-origin.ts`) or on `127.0.0.1`; a copy of an installed lab on `127.0.0.1` alone. `null` when the dial names no
 * fork, the forwarder is no loopback origin, names no port of its own or is spelled any other way, the canonical origin
 * is neither a loopback one nor the lab of a gate's copy, or both are one socket. A caller refuses on `null`; it never
 * falls back to the live target.
 */
export function createLoopbackTargetDial(dial: RuntimeForkDial): ForkTargetDial | null {
  const forwarder = loopbackOriginOf(dial.loopbackOrigin)
  const canonical = canonicalTargetOf(dial)
  if (dial.forkId.trim() === '' || forwarder === null || canonical === null) return null
  const { hostname, port, origin } = forwarder.url
  // A fork gets a port of its own. The scheme's default one, said or not, reads as '' and is never a fork's.
  if (port === '' || forwarder.scheme !== canonical.scheme) return null
  if (hostname !== canonical.url.hostname && hostname !== '127.0.0.1') return null
  if (
    canonical.kind === 'loopback' &&
    forwarder.bind === canonical.bind &&
    port === canonical.url.port
  )
    return null
  return Object.freeze({
    kind: 'fork_forwarder',
    forkId: dial.forkId,
    canonicalOrigin: canonical.url.origin,
    forwarderOrigin: origin,
    scheme: canonical.scheme,
    physicalHost: forwarder.bind,
    physicalPort: Number(port),
  })
}
