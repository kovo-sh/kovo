/**
 * The anonymous control the prove host sends after every `field_scope_rls` mask round: the witness's own request without
 * an account, refused with `401`. Hand-built kernel rounds append it, since the kernel confirms nothing without one.
 */
import type { RawFactExchangeInput } from '../../src/server/kernel/index.ts'

const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(['authorization', 'cookie'])

/** `exchanges` with that control last; unchanged when the round has no such witness. */
export function withAnonControl(
  exchanges: readonly RawFactExchangeInput[],
  witnessExchangeId: string,
): RawFactExchangeInput[] {
  const witness = exchanges.find(e => e.exchangeId === witnessExchangeId)
  if (witness === undefined) return [...exchanges]
  const clock = Math.max(...exchanges.flatMap(e => [e.sentOrder ?? 0, e.doneOrder ?? 0]))
  const isStamped = exchanges.every(e => typeof e.sentOrder === 'number')
  const body = String(witness.pathAndQuery).startsWith('/graphql')
    ? { errors: [{ message: 'Sign in first', extensions: { code: 'UNAUTHENTICATED' } }] }
    : { error: 'unauthenticated' }
  return [
    ...exchanges,
    {
      exchangeId: 'host_anon_control',
      seq: Math.max(...exchanges.map(e => e.seq)) + 1,
      ...(isStamped ? { sentOrder: clock + 1, doneOrder: clock + 2 } : {}),
      origin: witness.origin,
      method: witness.method,
      pathAndQuery: witness.pathAndQuery,
      actorPersona: null,
      tenant: null,
      role: null,
      status: 401,
      requestHeaders: Object.fromEntries(
        Object.entries(witness.requestHeaders ?? {}).filter(
          ([name]) => !CREDENTIAL_HEADERS.has(name.toLowerCase()),
        ),
      ),
      ...(witness.requestBody === undefined ? {} : { requestBody: witness.requestBody }),
      ...(witness.requestJson === undefined ? {} : { requestJson: witness.requestJson }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
      responseJson: body,
    },
  ]
}
