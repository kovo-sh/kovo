/** An outside HTTPS host (a script CDN, say) on loopback, which the production sign-in browser reaches by its real name. */
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import {
  certificatePem,
  mintEphemeralCa,
  mintEphemeralLeaf,
} from '../../src/server/boundary/browser/cross-site-proxy.ts'
import {
  buildLabVendorRelayPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import type { DriveOptions } from './form-login-driver.ts'

/** A public address by the sign-in's own check; the test's proxy dials the loopback server instead. */
const PUBLIC_ADDRESS = '93.184.216.34'

export interface OutsideHost {
  readonly origin: string
  /** `METHOD /path?query` of every request that reached the host. */
  readonly asked: string[]
  /** The `Cookie` headers it was sent. */
  readonly cookies: string[]
  /** How a sign-in reaches it, for `signInAt`. */
  readonly drive: Pick<DriveOptions, 'upstreams' | 'resolveHost' | 'launchBrowser'>
  /** From now on nobody answers there, until `comeBack`. */
  readonly goAway: () => Promise<void>
  readonly comeBack: () => Promise<void>
}

/** `files` by path, or a redirect to another path; each answer sets a cookie that any site's page would send back. */
export async function outsideHost(
  t: TestContext,
  host: string,
  files: Readonly<Record<string, { type: string; body: string } | { to: string }>>,
): Promise<OutsideHost> {
  const ca = mintEphemeralCa('test outside host CA')
  const leaf = mintEphemeralLeaf(ca, host)
  const asked: string[] = []
  const cookies: string[] = []
  const server = createServer(
    {
      key: leaf.key.export({ type: 'pkcs8', format: 'pem' }),
      cert: certificatePem(leaf.der) + certificatePem(ca.der),
    },
    (req, res) => {
      asked.push(`${req.method} ${req.url}`)
      if (req.headers.cookie !== undefined) cookies.push(req.headers.cookie)
      const file = files[new URL(req.url ?? '/', 'https://x').pathname]
      const headers = {
        'access-control-allow-origin': '*',
        'set-cookie': `seen=${asked.length}; Path=/; Secure; SameSite=None`,
      }
      if (file === undefined) return void res.writeHead(404, headers).end()
      if ('to' in file) return void res.writeHead(302, { ...headers, location: file.to }).end()
      res.writeHead(200, { ...headers, 'content-type': file.type }).end(file.body)
    },
  )
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => (server.closeAllConnections(), server.close()))
  const { port } = server.address() as AddressInfo
  const pin = {
    kind: 'lab_vendor_relay_ca_spki',
    spkiSha256Base64: createHash('sha256').update(ca.spki).digest('base64'),
  } as const
  return {
    ...{ origin: `https://${host}`, asked, cookies },
    goAway: async () => {
      const closed = once(server, 'close')
      server.close()
      server.closeAllConnections()
      await closed
    },
    comeBack: async () => {
      server.listen(port, '127.0.0.1')
      await once(server, 'listening')
    },
    drive: {
      upstreams: new Map([
        [`https://${host}:443`, { host: '127.0.0.1', port, allowConnect: true }],
      ]),
      resolveHost: async name => [name === host ? PUBLIC_ADDRESS : '127.0.0.1'],
      launchBrowser: pinnedHosts =>
        launchPlaywrightChromium<AuthBrowserDriver>(
          buildLabVendorRelayPlaywrightChromiumLaunchOptions(pin, {
            pinnedHosts,
            processes: 'per_site',
          }),
        ),
    },
  }
}
