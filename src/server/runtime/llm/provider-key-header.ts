/**
 * The one header that carries a provider key, shared by model turns and the `GET <endpoint>/models` probes: OpenRouter
 * (in-region hosts included) takes `authorization: Bearer` for every protocol, other `messages` endpoints `x-api-key`.
 */
import { isOpenRouterOrigin, type ProviderProtocol } from '../../../domain.ts'

type ProviderKeyHeader =
  | { readonly name: 'authorization'; readonly value: `Bearer ${string}` }
  | { readonly name: 'x-api-key'; readonly value: string }

export function providerKeyHeader(target: {
  readonly endpoint: string
  readonly protocol: ProviderProtocol
  readonly key: string
}): ProviderKeyHeader {
  return target.protocol === 'messages' && !isOpenRouterOrigin(new URL(target.endpoint).origin)
    ? { name: 'x-api-key', value: target.key }
    : { name: 'authorization', value: `Bearer ${target.key}` }
}
