/** The R3-05 review packet's shape and fixed text (kernel-review-packet.mts builds it). No imports. */

export interface KernelReviewPacketOmitted {
  readonly importers: number
  readonly tests: number
  readonly corpusPins: number
}

export type KernelReviewPacket =
  | {
      readonly kind: 'packet'
      readonly markdown: string
      readonly bytes: number
      readonly elapsedMs: number
      readonly omitted: KernelReviewPacketOmitted
    }
  | { readonly kind: 'unavailable'; readonly markdown: string; readonly reason: string }

export const PACKET_HEADER = [
  '', // the brief before the packet ends with a single newline
  '## Host context map (advisory, pre-assembled; NOT a review)',
  'A static `$0` index the host built from git objects so you can skip cold repo grepping. It is NOT evidence',
  'and NOT a verdict: you MUST still read the raw diff and every numbered file yourself, verify anything below',
  'independently, and author your own rejecting FP corpus pin. Lists can be incomplete (dynamic or',
  'non-relative imports, generated paths); grep further wherever your audit needs it.',
]

/** The brief's section when there is no map: the reviewer is told why and builds their own. */
export function unavailablePacket(range: string, reason: string): KernelReviewPacket {
  const markdown = [
    ...PACKET_HEADER.slice(0, 2),
    `Unavailable for \`${range}\` (${reason}); map importers, tests and corpus pins yourself.`,
    '',
  ].join('\n')
  return { kind: 'unavailable', markdown, reason }
}

/** One dispatcher telemetry line per packet (bytes, latency, per-list omissions or the failure reason). */
export function kernelReviewPacketLogLine(stream: string, packet: KernelReviewPacket): string {
  const prefix = `[kovo-dispatch] KERNEL_REVIEW_PACKET job=${stream}`
  if (packet.kind === 'unavailable')
    return `${prefix} status=unavailable reason=${JSON.stringify(packet.reason)}`
  const o = packet.omitted
  const truncated = o.importers + o.tests + o.corpusPins > 0
  return (
    `${prefix} status=ok bytes=${packet.bytes} ms=${packet.elapsedMs} truncated=${truncated}` +
    ` omitted_importers=${o.importers} omitted_tests=${o.tests} omitted_corpus_pins=${o.corpusPins}`
  )
}
