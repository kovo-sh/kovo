/** Real live pages of one signed-in persona over a loopback app: Chromium, the WireTap and the broker are all genuine. */
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { LiveJarBinding } from '../../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import type { HopCustody } from '../../src/server/core/ports/kovo-scan-runtime-http.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'
import { PLAIN_LIVE_PAGE } from './live-page-test-fakes.ts'

/** The persona's vault cookie: the broker alone holds it, so a request without it never crossed the broker. */
export const VAULT_COOKIE = 'viewersession=loopbackLiveViewerSecret42'

/** One request the app received. */
export interface AppHit {
  readonly method: string
  readonly path: string
  readonly cookie: string
  readonly headers: IncomingHttpHeaders
  readonly body: string
}

/** How the persona signs in: its vault cookie unless a test names another credential. */
export type ViewerCredential = Pick<ResolvedPersona, 'authKind' | 'headerName' | 'secret'> &
  Pick<Partial<ResolvedPersona>, 'extraHeaders'>
const COOKIE_CREDENTIAL: ViewerCredential = {
  ...{ authKind: 'cookie', headerName: 'Cookie', secret: VAULT_COOKIE },
}

/** Serve `app` on loopback and open live pages on it; `null` (test skipped) on a node without Chromium. */
export async function loopbackLivePages(
  t: TestContext,
  app: (hit: AppHit, res: ServerResponse) => void,
  credential: ViewerCredential = COOKIE_CREDENTIAL,
  runId: string | null = null,
) {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    t.skip(
      `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`,
    )
    return null
  }
  const hits: AppHit[] = []
  const server = createServer(async (req: IncomingMessage, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const hit = {
      method: req.method ?? '',
      path: req.url ?? '',
      cookie: req.headers.cookie ?? '',
      headers: req.headers,
      body: Buffer.concat(chunks).toString('utf8'),
    }
    if (hit.path !== '/favicon.ico') hits.push(hit)
    app(hit, res)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [] },
    ...credential,
  } as unknown as ResolvedPersona
  const personas = new Map([['viewer', viewer]])
  const scoping =
    runId === null
      ? {}
      : { scopePolicy: { runId, mode: 'ephemeral_lab' as const, targetOrigins: [origin] } }
  const grant = makeLabGrant(origin, { tier: 3, personas, ...scoping }) as unknown as Grant
  // A page of a named run is only sent once that run's live target is sealed.
  const broker = new (runId === null ? RequestBroker : SealedRunBroker)({
    rejectUnauthorized: false,
  })
  const scoped = new ScopedBrowser(broker)
  const runtime = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  if (runtime === null) throw new Error('the live browser seam did not bind')
  t.after(async () => {
    await scoped.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  /** `hopCustody`: `shared_explore` looks around on the shared lab, `isolated_prove` owns a lab copy. */
  const open = (
    jar: LiveJarBinding = { jar: 'lease' },
    hopCustody: HopCustody = 'shared_explore',
  ) =>
    runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: async at => ({ ...(await HOP_LEASE_ONLY(at)), hopCustody }),
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => ['loopbackLiveNonce0123456789abcdefABCDEF'],
      entry: { kind: 'navigate' },
      jar,
      ...PLAIN_LIVE_PAGE,
    })
  return { origin, hits, open }
}
