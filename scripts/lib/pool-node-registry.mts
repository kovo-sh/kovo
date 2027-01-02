/**
 * A pool node's OWN registry: `{ "nodes": [entry] }` (mode 0600) at the node's canonical
 * `~/.config/kovo/compute-pool.json`, so `nodeRole()` (worker-memcap.mjs) on that node resolves its
 * `KOVO_POOL_NODE` to `headless` instead of failing closed as `unknown` (a node the DEFAULT_POOL fallback does not
 * list). Only the node's own coordinator entry travels: never sibling nodes or the coordinator's `local` topology.
 *
 * Shipped by pool-join.sh step 6 (this file as a CLI: `script` prints the remote step) and kept converged by
 * kovo-pool-sync.mjs (`ownNodeRegistry` feeds its atomic, digest-verified state-file sync).
 *
 * CLI: node scripts/lib/pool-node-registry.mts path | doc|script <pool-join register JSON | registry entry JSON>
 * Exit: 0 printed, 1 the entry does not parse as a single dispatchable registry node, 2 usage.
 */
import { createHash } from 'node:crypto'
import { CANONICAL_LAYOUT, PoolConfigError, loadPoolConfig } from './pool-registry.mts'
import { shellQuote } from './pool-remote-run.mts'
import { buildStateFileScript } from './pool-sync-state-files.mts'

/** The registry file name inside the node's canonical state dir (`CANONICAL_LAYOUT.state`, `~/.config/kovo`). */
export const NODE_REGISTRY_FILENAME = 'compute-pool.json'
/** pool-join / pool-sync probe marker: `NODE_REGISTRY=<sha256> <mode>` or `NODE_REGISTRY=missing`. */
export const NODE_REGISTRY_MARKER = 'NODE_REGISTRY'

export interface OwnNodeRegistry {
  readonly text: string
  readonly b64: string
  readonly digest: string
}

/**
 * The node's single-entry registry, normalized through the one registry parser (so pool-join and pool-sync ship
 * byte-identical docs). Throws when the entry is not exactly one valid node.
 */
export function ownNodeRegistry(entry: unknown): OwnNodeRegistry {
  // `local` is the parser's derived flag on an already-loaded entry, never a registry key.
  const raw = entry && typeof entry === 'object' ? { ...entry, local: undefined } : entry
  const parsed = loadPoolConfig({
    env: { KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [raw] }) },
    includeBrokerNodes: true,
    includeTestsOnlyNodes: true,
  })
  const [node] = parsed
  if (parsed.length !== 1 || !node || node.local)
    throw new PoolConfigError(`not a single remote pool node entry: ${JSON.stringify(entry)}`)
  const { local: _local, ...own } = node
  const text = `${JSON.stringify({ nodes: [own] }, null, 2)}\n`
  const bytes = Buffer.from(text, 'utf8')
  return {
    text,
    b64: bytes.toString('base64'),
    digest: createHash('sha256').update(bytes).digest('hex'),
  }
}

/** pool-join's remote step: the shared state-file `apply` script, its stdin bound to the inline base64 payload. */
function shipScript(own: OwnNodeRegistry): string {
  const apply = buildStateFileScript(
    NODE_REGISTRY_FILENAME,
    NODE_REGISTRY_MARKER,
    'apply',
    own.digest,
  )
  return [': pool-join:registry-ship', `exec <<<${shellQuote(own.b64)}`, apply].join('\n')
}

function main(argv: readonly string[]): number {
  const [cmd, json] = argv
  // The node-side display path (`~/` = the node's $HOME), from the canonical layout: never a second literal.
  if (cmd === 'path' && json === undefined) {
    process.stdout.write(`${CANONICAL_LAYOUT.state}/${NODE_REGISTRY_FILENAME}\n`)
    return 0
  }
  if ((cmd !== 'doc' && cmd !== 'script') || !json) {
    process.stderr.write(
      'usage: pool-node-registry.mts path | doc|script <register-json|entry-json>\n',
    )
    return 2
  }
  let own: OwnNodeRegistry
  try {
    const value: unknown = JSON.parse(json)
    const entry =
      value && typeof value === 'object' && 'entry' in value
        ? (value as { entry: unknown }).entry
        : value
    own = ownNodeRegistry(entry)
  } catch (err) {
    process.stderr.write(
      `pool-node-registry: ${err instanceof Error ? err.message : String(err)}\n`,
    )
    return 1
  }
  process.stdout.write(
    cmd === 'doc'
      ? `${JSON.stringify(JSON.parse(own.text))} ${own.digest}\n`
      : `${shipScript(own)}\n`,
  )
  return 0
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
