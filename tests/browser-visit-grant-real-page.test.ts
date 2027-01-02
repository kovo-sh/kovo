/**
 * One page visit as product code makes it: `bindScopedBrowserGrant` over the real `ScopedBrowser`, real Chromium and a
 * loopback app. The page's call of the host's callback is attested, and on a low tier an account's page reads but a
 * request that would act with the account's rights never reaches the app.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  KOVO_EXECUTION_ATTESTATION_BINDING,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const NONCE = 'visit-connection-nonce-0123456789'
const READ = '/api/notes'
const PRIVILEGED = '/admin/users/7?action=impersonate'

/**
 * The real broker refuses every request of an account below tier 2 by itself. This one sends them, so that only the
 * browser's own guard can hold one back.
 */
class SendingBroker extends SealedRunBroker {
  override executeHttp(...[req, grant, ...rest]: Parameters<SealedRunBroker['executeHttp']>) {
    return super.executeHttp(req, { ...grant, tier: 2 }, ...rest)
  }
}

async function chromiumGap(): Promise<string | null> {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    return null
  } catch (err) {
    return `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
}

const member = (origin: string): ResolvedPersona => ({
  ...{ id: 'persona-alice', handle: 'alice', roleLabel: 'member', originAllowlist: [origin] },
  ...{ authKind: 'bearer', headerName: null, secret: 'fixture-alice-value', canaryMarkers: [] },
})

describe('a page visit through the bound grant', () => {
  it('attests the page callback and holds back a privileged request on a low tier', async t => {
    const gap = await chromiumGap()
    if (gap !== null) return t.skip(gap)
    const seen: string[] = []
    const { origin } = await listenDisposable(t, (req, res) => {
      seen.push(req.url ?? '')
      if (req.url !== '/')
        return void res.writeHead(200, { 'content-type': 'text/plain' }).end('ok')
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<!doctype html><title>notes</title><script>
        ${KOVO_EXECUTION_ATTESTATION_BINDING}('${NONCE}')
        fetch('${READ}'); fetch('${PRIVILEGED}').catch(() => {})
      </script>`)
    })
    const broker = new SendingBroker({ rejectUnauthorized: false })
    const browser = new ScopedBrowser(broker)
    t.after(async () => {
      await browser.close()
      await broker.closeTransport()
    })
    const grant: Grant = {
      ...{ origin, tier: 1, maxRpsPerOrigin: 1000, allowLocalLab: true },
      personas: new Map([['alice', member(origin)]]),
      canRead: o => o === origin,
      audit: () => undefined,
    }
    const port = createBrowserPort({
      openBrowser: async () => ({ browser, close: async () => undefined }),
    })
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] })
    const visit = await runtime.visitPage('alice', `${origin}/`, {
      ...{ universe: CANONICAL_LOGIN, requestGuard: UNGUARDED_REQUESTS, signal: undefined },
      ...{ attestationNonce: NONCE, timeoutMs: 20_000 },
      onCounter: () => undefined,
    })
    assert.equal(visit.c8Attestation?.verified, true)
    assert.equal(visit.c8Attestation?.callbackCount, 1)
    assert.ok(seen.includes(READ), 'an ordinary read still reaches the app')
    assert.ok(!seen.includes(PRIVILEGED), 'the privileged request was held back')
  })
})
