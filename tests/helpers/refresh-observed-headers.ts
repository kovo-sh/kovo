/** Headers a headless refresh saw on the wire, through the production observer (exact persona-origin scope). */
import {
  createAuthWireObserver,
  type AuthWireObservation,
} from '../../src/server/boundary/auth/auth-wire-observer.ts'
import { refreshPolicy } from './auth-origin-policy-helpers.ts'

export function observedOnRefresh(
  target: string,
  ...requests: ReadonlyArray<readonly [url: string, headers: Record<string, string>]>
): AuthWireObservation['headersByOrigin'] {
  const observer = createAuthWireObserver({
    policy: refreshPolicy({
      targetUrl: new URL(target),
      allowLocalLab: false,
      allowedOrigins: [target, ...requests.map(([url]) => new URL(url).origin)],
    }),
    exactOriginHeadersOnly: true,
    recordCustody: false,
    onNavigationOrigin: undefined,
    publicHeaders: [],
    provenHeaderNames: new Set(),
  })
  for (const [url, headers] of requests)
    observer.observeRouted({ url: () => url, headers: () => headers })
  return observer.snapshot().headersByOrigin
}
