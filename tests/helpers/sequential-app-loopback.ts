/** A loopback app that mints sequential ids, and the `tenancy_handle_squat` proof script against it. */
import type { TestContext } from 'node:test'
import { USERS } from './authz-core-loopback.ts'
import { listenDisposable } from './disposable.ts'

/** One copy of `app-a`: ids in sequence, served to whoever knows them, for the first `reads` foreign reads. */
export async function sequentialApp(t: TestContext, reads: number): Promise<string> {
  const items = new Map<string, { name: string; owner: string }>()
  let served = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const answer = (status: number, body: unknown): void =>
        void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      const who =
        USERS.get(req.headers.authorization ?? '') ?? String(req.headers['x-session'] ?? '')
      if (!['tok-a', 'tok-b', 'olga', 'mia'].includes(who))
        return answer(401, { error: 'unauthorized' })
      if (req.method === 'POST') {
        const { name = '' } = JSON.parse(Buffer.concat(chunks).toString() || '{}')
        const id = String(773_000_001 + items.size)
        items.set(id, { name, owner: who })
        return answer(201, { id, name })
      }
      const id = (req.url ?? '').split('/').at(-1) ?? ''
      const item = items.get(id)
      if (item === undefined || (item.owner !== who && ++served > reads))
        return answer(404, { error: 'not_found' })
      return answer(200, { id, name: item.name })
    })
  })
  return origin
}

/** Member A predicts the id of owner B's next item, then reads it. */
export const SEQUENTIAL = `
const a = kovo.user('member_a'), b = kovo.user('owner_b')
const p = String(Number((await (await a.fetch('/fixture-a/items', { method: 'POST', json: {} })).json()).id) + 1)
await kovo.control('commit', () => a.fetch('/fixture-a/items/' + p))
await kovo.setup(() => b.fetch('/fixture-a/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => a.fetch('/fixture-a/items/' + p), { witness: 'handle_squat', params: { handle: p } })`
