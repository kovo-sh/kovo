/**
 * SANDBOX-RULE network admission (`layer: runtime`): `--network <name>` accepts one plain engine network name (never
 * `host` or an `ns:` mode), or, for role `lab` alone, `container:<name>` of a container of a fork Kovo itself started
 * ({@link isForkContainer}): the namespace joined is then already on the fork's own bridge only. And
 * `network connect <network> <container>` joins ONLY a Kovo lab bridge (`kovo-lab-*`) and a Kovo-managed container:
 * its `kovo-*` plain name, or an engine container id (a peer attested on the live network by its id). Any other
 * target, e.g. an arbitrary live sibling's name, is refused.
 */
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import type { SandboxRuleRole } from './sandbox-rule.ts'

const isNetworkNameChar = (ch: string, first: boolean): boolean =>
  (ch >= 'a' && ch <= 'z') ||
  (ch >= 'A' && ch <= 'Z') ||
  (ch >= '0' && ch <= '9') ||
  (!first && (ch === '_' || ch === '.' || ch === '-'))

const JOINED = 'container:'

/**
 * A fork's app container or one of its sibling clones, by the name Kovo gives it (`lab-fork-coordinator.ts`,
 * `lab-fork-snapshot-pod.ts`, `lab-fork-opaque-clone.ts`).
 */
const isForkContainer = (name: string): boolean =>
  isPlainHostAlias(name) &&
  (name.startsWith('kovo-lab-fork-') || name.startsWith('kovo-lab-opaque-'))

/** `--network` value check: `null` for a plain network, or a fork container whose namespace a `lab` clone joins. */
export function checkContainerNetwork(value: string, role: SandboxRuleRole): string | null {
  if (!value.startsWith(JOINED)) return checkPlainNetwork(value)
  const owner = value.slice(JOINED.length)
  if (role !== 'lab') return `network "${value}" is not admitted for role ${role}`
  return isForkContainer(owner) ? null : `network "${value}" joins no container of a Kovo fork`
}

/** `null` for a plain, non-`host` network name, else why it is refused. */
function checkPlainNetwork(value: string): string | null {
  const chars = [...value]
  if (chars.length === 0 || !chars.every((ch, i) => isNetworkNameChar(ch, i === 0))) {
    return `network "${value}" is not a plain network name (host/container:/ns: modes are forbidden)`
  }
  return value.toLowerCase() === 'host' ? 'host networking is forbidden' : null
}

const isLowerHex = (ch: string): boolean => (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')

/** A container engine id as the engine prints it: 64 lowercase hex digits, or its 12-digit short form. */
const isEngineContainerId = (value: string): boolean =>
  (value.length === 64 || value.length === 12) && [...value].every(isLowerHex)

/** `network connect` positionals check: `null` for a Kovo lab network and a Kovo-managed container. */
export function checkNetworkConnectTarget(network: string, container: string): string | null {
  const plain = checkPlainNetwork(network)
  if (plain !== null) return plain
  if (!network.startsWith('kovo-lab-')) return `network "${network}" is not a Kovo lab network`
  const kovoName = container.startsWith('kovo-') && isPlainHostAlias(container)
  return kovoName || isEngineContainerId(container)
    ? null
    : `container "${container}" is neither a Kovo-managed container name nor an engine container id`
}
