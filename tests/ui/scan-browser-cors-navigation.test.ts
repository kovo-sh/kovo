/**
 * A sign-in that comes back to the app from another site: which cookies the navigation carries, and which cookies its
 * answer leaves behind, in the scan browser and in the same Chromium without interception. The provider's page
 * (`localhost`) posts a form to the app, to its own window or to a frame; the app answers with a page or a redirect.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { Page } from 'playwright-core'
import {
  cookieNames,
  PLAIN_HTTP_HOST,
  plainPage,
  scanPage,
  serveApp,
  setCookieLines,
} from '../helpers/scan-beside-chromium.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** `<how the provider hands back>-<where>-<what the app answers>`. */
const RETURNS = [
  'post-window-200',
  'post-window-302',
  'post-window-303',
  'post-window-307',
  'get-window-200',
  'post-popup-303',
  'post-frame-200',
  'post-frame-303',
  'get-frame-200',
] as const

/**
 * The cookies an answer of the app at `host` sets. On a lab's plain `http:` the scan browser keeps a `Secure` cookie that
 * Chromium drops, on purpose (`secureCookieRidesTo`), unless its name requires `Secure`: there the two must agree.
 */
const issuedAt = (host: string, name: string): string[] =>
  setCookieLines(name).map(line =>
    host === PLAIN_HTTP_HOST && line.endsWith('; Secure') ? `__Secure-${line}` : line,
  )

async function apps(t: TestContext, host: string) {
  const arrivals: string[] = []
  const app = await serveApp(t, (req, res) => {
    const [, step = '', name = ''] = (req.url ?? '').split('?')[0]!.split('/')
    if (step === '') return void res.writeHead(404).end()
    arrivals.push(`${req.method} ${step} ${name}: ${cookieNames(req.headers.cookie)}`)
    const status = Number(name.split('-').at(-1))
    const type = { 'content-type': 'text/html' }
    if (step === 'back' && status !== 200)
      return void res
        .writeHead(status, { location: `/home/${name}`, 'set-cookie': issuedAt(host, name) })
        .end()
    const own = `fetch('/own/${name}').then(() => {
      document.body.append(Object.assign(document.createElement('p'), { id: 'landed' }))
      top?.postMessage('landed', '*'); opener?.postMessage('landed', '*')
    })`
    const sets = step === 'back' ? { 'set-cookie': issuedAt(host, name) } : {}
    res.writeHead(200, { ...type, ...sets }).end(`<body><script>${own}</script>`)
  })
  const origin = `http://${host}:${app.port}`
  const provider = await serveApp(t, (req, res) => {
    const name = (req.url ?? '').slice(1)
    const [method, where] = name.split('-')
    const target = { window: '_self', popup: '_blank', frame: 'inner' }[where ?? ''] ?? '_self'
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<body><iframe name="inner"></iframe>
      <form method="${method}" action="${origin}/back/${name}" target="${target}" rel="opener">
        <input name="token" value="t"><button>go</button></form>
      <script>addEventListener('message', () =>
        document.body.append(Object.assign(document.createElement('p'), { id: 'landed' })))</script>`,
    )
  })
  return { origin, provider: `http://localhost:${provider.port}`, arrivals }
}

async function signInOver(page: Page, at: Awaited<ReturnType<typeof apps>>) {
  for (const name of RETURNS) {
    await page.goto(`${at.provider}/${name}`)
    await page.locator('button').click()
    await page.locator('#landed').waitFor({ state: 'attached' })
  }
  await page.goto(`${at.origin}/end/all`)
  await page.locator('#landed').waitFor({ state: 'attached' })
  return at.arrivals
}

describe('a sign-in that comes back from another site', () => {
  for (const host of ['127.0.0.1', PLAIN_HTTP_HOST])
    test(`at ${host}: the app receives and stores what it does with plain Chromium`, async t => {
      const run = async (open: typeof plainPage) => {
        const at = await apps(t, host)
        return await signInOver(await open(t, { origins: [at.provider, at.origin] }), at)
      }
      const [plain, scan] = await Promise.all([run(plainPage), run(scanPage)])
      if (process.env.SHOW) console.log(plain.join('\n'), '\n-----\n', scan.join('\n'))
      assert.deepEqual(scan, plain)
    })
})
