/**
 * A request the host sent for its own use, which no scan step asked for, as `broker_exchanges.exchange_kind` stores it:
 * `host_identity_read` asks a caller who it is, `host_renewal_proof` asks it with one renewed session cookie alone. A
 * scan's own exchange has none.
 */
export const HOST_EXCHANGE_KINDS = ['host_identity_read', 'host_renewal_proof'] as const
export type HostExchangeKind = (typeof HOST_EXCHANGE_KINDS)[number]
