/**
 * SANDBOX-RULE network admission (`layer: runtime`): `--network <name>` accepts one plain engine network name (never
 * `host`, `container:` / `ns:` modes), and `network connect <network> <container>` joins ONLY a Kovo lab bridge
 * (`kovo-lab-*`) and a Kovo-managed container: its `kovo-*` plain name, or an engine container id (a peer attested on
 * the live network by its id). Any other target, e.g. an arbitrary live sibling's name, is refused.
 */
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'

const isNetworkNameChar = (ch: string, first: boolean): boolean =>
  (ch >= 'a' && ch <= 'z') ||
  (ch >= 'A' && ch <= 'Z') ||
  (ch >= '0' && ch <= '9') ||
  (!first && (ch === '_' || ch === '.' || ch === '-'))

/** `--network` value check: `null` for a plain, non-`host` network name, else why it is refused. */
export function checkContainerNetwork(value: string): string | null {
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
  const plain = checkContainerNetwork(network)
  if (plain !== null) return plain
  if (!network.startsWith('kovo-lab-')) return `network "${network}" is not a Kovo lab network`
  const kovoName = container.startsWith('kovo-') && isPlainHostAlias(container)
  return kovoName || isEngineContainerId(container)
    ? null
    : `container "${container}" is neither a Kovo-managed container name nor an engine container id`
}
