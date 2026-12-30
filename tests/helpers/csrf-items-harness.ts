/** A loopback items app behind a per-session CSRF token, driven through the real prove host, broker and kernel. */
import type { TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'

/** Items behind a per-session CSRF token; the clean build also checks the owner. */
export async function csrfItemsHarness(t: TestContext, clean: boolean) {
  const items = new Map<string, { id: string; name: string; by: string }>()
  const wire: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const reply = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    const by = String(req.headers['x-session'] ?? '')
    const path = req.url ?? '/'
    wire.push(`${by} ${req.method} ${path}`)
    if (by === '') return reply(401, { error: 'unauthorized' })
    const token = by === 'tok-a' ? 'f0e1d2c3b4' : '94a5b6c7d8'
    if (path === '/api/csrf') return reply(200, { token })
    if (req.method !== 'GET' && req.headers['x-csrf-token'] !== token)
      return reply(403, { error: 'csrf' })
    if (req.method === 'POST') {
      const item = {
        id: `it_${items.size}c41e07b9d2`,
        name: String(JSON.parse(raw).name ?? ''),
        by,
      }
      items.set(item.id, item)
      return reply(201, item)
    }
    const item = items.get(path.split('/').at(-1) ?? '')
    if (item === undefined || (clean && item.by !== by)) return reply(404, { error: 'not_found' })
    if (req.method === 'PATCH') item.name = String(JSON.parse(raw).name)
    reply(200, item)
  })
  const persona = (sid: string, tenant: string) => ({
    ...{ headers: { 'x-session': sid }, tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { alice: persona('tok-a', 'tenant-a'), bob: persona('tok-b', 'tenant-b') },
  })
  t.after(() => rt.dispose())
  const prove = (script: string) =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  return { prove, wire }
}
