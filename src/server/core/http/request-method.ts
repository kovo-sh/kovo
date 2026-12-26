/** The HTTP request behind a recorded wire verb. Pure, zero I/O. */

/** Recorded method of a `kovo.ws` conversation (round exchange, run fact and custody receipt). */
export const WS_EXCHANGE_METHOD = 'WS'

/** A WebSocket conversation is opened by a `GET` handshake (RFC 6455 section 4.1); any other verb is its own method. */
export const requestMethodOf = (wireVerb: string): string =>
  wireVerb === WS_EXCHANGE_METHOD ? 'GET' : wireVerb
