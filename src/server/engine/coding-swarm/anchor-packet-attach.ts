/**
 * C3 W2 (edge E5): the source lines behind a followed `kovo-board lead --at file:line`, attached to the worker spawned on
 * that lead. The host reads the packet from the run's `/repos` checkout at the spawn (`SourceRouteSink`), so the
 * worker opens on verbatim, host-verified code (in its own `messages[2]`, never the shared KV head) and can write its
 * first proof without reading the file again.
 */
import type { LeadSourcePacket, SourceRouteSink } from './source-route-sink.ts'

/** Who reads the packet, as its counter scope: the spawn that attaches it, or the footer row naming its `file:line`. */
export type LeadPacketUse = 'spawn' | 'footer'

/** The packet of board lead `#leadSeq` (`null`: the lead named no `--at`, or its packet is withheld). */
export type LeadPacketReader = (leadSeq: number, use: LeadPacketUse) => LeadSourcePacket | null

/** `[source <path>:<line>]` head, then every line as `cat -n` prints it (`<n>\t<text>`). */
export function renderAnchorPacket(p: LeadSourcePacket): string {
  const rows = p.text.split('\n').map((line, i) => `${p.startLine + i}\t${line}`)
  const head = `[source ${p.path}:${p.line}] /repos/${p.path} lines ${p.startLine}-${p.endLine}, read by the host:`
  return [head, ...rows].join('\n')
}

/**
 * The run's packet reader. Source lines can be very long (minified code): a packet over `maxBytes`, the session's bound
 * on one tool result, is withheld whole and counted, and so is an anchor whose file no longer reads. The lead line still names its `file:line`.
 */
export function leadPacketReader(
  sources: Pick<SourceRouteSink, 'leadPacket'>,
  maxBytes: number,
  counter: (name: string) => void,
): LeadPacketReader {
  return (leadSeq, use) => {
    const read = sources.leadPacket(leadSeq)
    if (read.kind === 'unanchored') return null
    if (read.kind === 'refused') {
      counter(`root.${use}.anchor_packet_unreadable`)
      return null
    }
    const { packet } = read
    if (Buffer.byteLength(renderAnchorPacket(packet), 'utf8') <= maxBytes) return packet
    counter(`root.${use}.anchor_packet_withheld_oversize`)
    return null
  }
}
