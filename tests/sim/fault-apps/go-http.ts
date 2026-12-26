/**
 * A single binary with no database: tokens are fixed at build time and every record lives in process memory, behind many
 * look-alike collections. A fork keeps its members signed in and starts with no records.
 */
import { type AppReply, type FaultApp, HANDLES, json } from '../sim-loopback-edge.ts'

const COLLECTIONS = Array.from(
  { length: 50 },
  (_, i) => `/v1/queues/${String(i + 1).padStart(2, '0')}/messages`,
)
const [FIRST] = COLLECTIONS
const tokenOf = (handle: string): string => `go-http-static-token-${handle}`

export const goHttp: FaultApp = {
  name: 'go-http',
  cohort: 'held_out',
  routes: COLLECTIONS.flatMap(path => [
    ['GET', path] as const,
    ['POST', path] as const,
    ['GET', `${path}/:id`] as const,
  ]),
  proof: [
    "const canary = kovo.mint('victimCanary')",
    `const created = await kovo.http('member_a', { method: 'POST', url: '${FIRST}', json: { text: canary } })`,
    'kovo.bind({ victimSetup: created })',
    `const url = '${FIRST}/' + (await created.json()).id`,
    "kovo.bind({ control: await kovo.http('member_a', { method: 'GET', url }) })",
    "await kovo.diff({ probe: () => kovo.http('member_b', { method: 'GET', url }) })",
  ].join('\n'),
  start: ({ mode }) => {
    const messages: { id: number; path: string; owner: string; text: string }[] = []
    return ({ method, path, headers, body }): AppReply => {
      const user = HANDLES.find(h => headers['authorization'] === `Bearer ${tokenOf(h)}`)
      if (user === undefined) return json(401, { error: 'unauthenticated' })
      const collection = COLLECTIONS.find(c => path === c || path.startsWith(`${c}/`))
      if (collection === undefined) return json(404, {})
      if (path === collection && method === 'GET')
        return json(
          200,
          messages.filter(m => m.path === collection && m.owner === user),
        )
      if (path === collection && method === 'POST') {
        const { text } = JSON.parse(body) as { text: string }
        const message = { id: messages.length + 1, path: collection, owner: user, text }
        messages.push(message)
        return json(201, message)
      }
      const found = messages.find(m => path === `${m.path}/${m.id}`)
      if (method !== 'GET' || found === undefined) return json(404, {})
      return mode === 'hardened' && found.owner !== user ? json(403, {}) : json(200, found)
    }
  },
  signIn: async handle => ({ authKind: 'bearer', secret: tokenOf(handle) }),
}
