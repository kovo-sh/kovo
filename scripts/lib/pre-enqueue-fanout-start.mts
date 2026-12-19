/**
 * The pre-enqueue fanout's start decision over its first peer placement (`placePreEnqueuePeers`, driven by
 * pre-enqueue-sharded.mts `dispatchPreEnqueue`). Before GATE-25S-FIX b a first placement with no leased peer fell
 * back to the single-node check (`sharded=0`) at once, even while eligible peers were online but momentarily busy:
 * a quarter of shard-eligible checks ran ~2x slower on one node.
 *
 *   - `single-node`: literally one reachable node (no peer placed, no online eligible peer left to late-join).
 *   - `stream`: the primary plus every placed peer start at once; each online peer still unplaced is a late-join slot
 *     (the stream's tail-queue attach probe re-polls placement while queued work pays for one more shard), so a busy
 *     pool starts on the primary alone and widens as peers free. Capacities: the primary weighted as the smallest
 *     placed peer (unit weight when it starts alone), then each peer's probed free capacity.
 */
export type FanoutStart =
  | { readonly kind: 'single-node' }
  | { readonly kind: 'stream'; readonly capacities: readonly number[]; readonly slots: number }

export function decideFanoutStart(
  placed: { readonly picks: readonly { readonly capacity: number }[]; readonly unplaced: number },
  tests: number,
): FanoutStart {
  if (!placed.picks.length && !placed.unplaced) return { kind: 'single-node' }
  const held = placed.picks.length + 1
  const slots = Math.max(0, Math.min(placed.unplaced, tests - held))
  const peers = placed.picks.map(p => p.capacity)
  return { kind: 'stream', capacities: [peers.length ? Math.min(...peers) : 1, ...peers], slots }
}
