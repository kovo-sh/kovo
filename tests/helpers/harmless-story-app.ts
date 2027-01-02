/** One app on 127.0.0.1 and one proof script against it, for the harmless-story tests of rules that need one user. */
import type { TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'

type Body = Readonly<Record<string, string>>
/** Answers one request: a string is an HTML page, anything else JSON. */
export type StoryApp = (body: Body, method: string, path: string) => unknown

export async function proveStory(
  t: TestContext,
  app: StoryApp,
  round: { oracle: string; mode?: string; script: string; args?: Record<string, unknown> },
) {
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = app(JSON.parse(raw || '{}') as Body, req.method ?? '', req.url ?? '/')
    const page = typeof reply === 'string'
    res.writeHead(200, { 'content-type': page ? 'text/html' : 'application/json' })
    res.end(page ? reply : JSON.stringify(reply))
  })
  const member = { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } }
  const rt = await createSeamScanRuntime({ target: origin, personas: { member } })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript(round)
}
