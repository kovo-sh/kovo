/** `providerWireFetch`: how a provider request leaves the host. */
import { isLocalModelEnvEnabled } from '../../../domain.ts'
import { EgressGateway } from '../../boundary/egress/gateway.ts'
import type { ProviderOptions, ProviderTestSeams } from './provider-core-options.ts'
import type { WireFetch } from './provider-routing.ts'
import { defaultStreamResponseLimit } from './provider-stream.ts'

const LOCAL_HOSTS = ['127.0.0.1', 'localhost']

/** The one way out to a provider: the test seam, else the egress gateway. */
export function providerWireFetch(
  options: Pick<ProviderOptions, 'responseLimit'>,
  { fetch: seamFetch, resolveHost: seamResolveHost }: ProviderTestSeams,
  timeoutMs: number,
): WireFetch {
  const responseLimit = options.responseLimit ?? defaultStreamResponseLimit
  return (url, init) =>
    seamFetch
      ? seamFetch(url, init)
      : EgressGateway.egressFetchStream(url, init, {
          allowLocalLab: false,
          ...(isLocalModelEnvEnabled() ? { allowedLoopbackOnlyHosts: LOCAL_HOSTS } : {}),
          timeoutMs,
          maxResponseBytes: Math.max(responseLimit * 2, 4 * 1024 * 1024),
          ...(seamResolveHost ? { resolveHost: seamResolveHost } : {}),
        })
}
