/**
 * Lab DNS -> canary broker bridge. Lab containers resolve through the run's `kovo-net-sinkhole`
 * (`runtime/lab/lab-net-sinkhole-sidecar.ts`), never the broker's own DNS listener, so the sinkhole hands every query it
 * attributed to one attested container of its run to the live brokers here. The broker that minted the token in the
 * name records it as a DNS callback whose peer is attested by the host's own container lookup. A query from a peer the
 * sinkhole could not attest is never offered: it stays a sinkhole witness event only.
 */
import type { DnsQnameForms } from './canary-broker-dns.ts'
import type { LabEgressPeerAttribution } from './canary-broker-types.ts'

/** One DNS query a lab sensor attributed to a container of its run, as spelled on the wire (pre-redaction). */
export interface AttestedLabDnsQuery extends DnsQnameForms {
  readonly peer: LabEgressPeerAttribution
  readonly peerIp: string
  readonly qtype: number
}

/** A live broker's intake of attested lab DNS queries. */
export interface LabDnsSink {
  recordLabDnsQuery(query: AttestedLabDnsQuery): void
}

/** Live brokers, weakly held so a dropped broker leaves with GC. */
const LAB_DNS_SINKS = new Set<WeakRef<LabDnsSink>>()

export function registerLabDnsSink(sink: LabDnsSink): void {
  LAB_DNS_SINKS.add(new WeakRef(sink))
}

/** Offer one attested query to every live broker; only the one that minted its token records it. */
export function bridgeLabDnsQuery(query: AttestedLabDnsQuery): void {
  for (const ref of LAB_DNS_SINKS) {
    const sink = ref.deref()
    if (sink === undefined) LAB_DNS_SINKS.delete(ref)
    else sink.recordLabDnsQuery(query)
  }
}
