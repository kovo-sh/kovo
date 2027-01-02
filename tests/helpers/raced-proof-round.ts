/**
 * One `intra_tenant_rbac` proof over a loopback app while sibling workers hold WebSocket conversations open on the same
 * origin: the real broker, barrier, prove host and kernel. Shared by the quiet-window replay and collision-note tests.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { TestContext } from 'node:test'
import { listenDisposable } from './disposable.ts'
import { createSeamScanRuntimeOnHost, type SeamScanSharedHost } from './seam-scan-runtime.ts'

const TOKENS = { owner: 'owner-session-4f8e2a91c7', member: 'member-session-4f8e2a91c7' } as const
const ROLES = { owner: 'admin', member: 'member' } as const
type Account = keyof typeof TOKENS
const ACCOUNTS = ['owner', 'member'] as const

/** A close frame with status 1000: the app ended the conversation. */
const CLOSE_1000 = Buffer.from([0x88, 0x02, 0x03, 0xe8])
/** A text frame `tick`. */
const TICK = Buffer.from([0x81, 0x04, ...Buffer.from('tick')])
export const RACED = 'coding_prove.quiesce.rejected.foreign_mutations_in_window'
export const REPLAYED = 'coding_prove.quiesce.window_race_replay'

export interface RacedRoundCase {
  /** `deletes_anyway`: the app refuses a member's delete and deletes the note all the same. */
  readonly app: 'deletes_anyway' | 'correct'
  /** How many sibling conversations end, one per round, at its first refused delete; each ends by deleting the newest note. */
  readonly siblings: number
  /** The script sends a request of its own that the app never answers, inside the window. */
  readonly hangsUp?: true
  /** The sibling conversation stays open until the proof is over. */
  readonly siblingEnd?: 'after_the_proof'
}

const scriptOf = (c: RacedRoundCase): string => `
  const [member, owner] = [kovo.user('member'), kovo.user('owner')]
  const make = async () => {
    const json = { title: kovo.mint('victimCanary') }
    return '/api/notes/' + (await (await owner.fetch('/api/notes', { method: 'POST', json })).json()).id
  }
  const older = await make()
  const newer = await make()
  await owner.fetch(newer)
  await owner.fetch(newer)
  ${c.hangsUp ? "await owner.fetch('/api/hang-up', { method: 'POST', json: {} }).catch(() => null)" : ''}
  await member.fetch(newer, { method: 'DELETE' })
  await member.fetch(newer, { method: 'DELETE' })
  await owner.fetch(newer)
  for (let n = 0; n < 6; n++) await owner.fetch(older)
  await kovo.probe(() => member.fetch(older))`

export async function proveRacedRound(t: TestContext, host: SeamScanSharedHost, c: RacedRoundCase) {
  const notes: { readonly id: string; readonly title: string }[] = []
  /** Ends the sibling's open conversation, and resolves once the host has recorded it. */
  const sibling: { ends: (() => Promise<void>) | null } = { ends: null }
  let siblingsLeft = c.siblings
  const refused = new Set<string>()
  let made = 0
  const { origin, server } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', async () => {
      const answer = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const who = ACCOUNTS.find(a => req.headers.authorization === `Bearer ${TOKENS[a]}`)
      if (who === undefined) return answer(401, { error: 'unauthenticated' })
      if (req.url === '/api/hang-up') return void req.socket.destroy()
      if (req.url === '/api/me') return answer(200, { id: `usr_${who}`, role: ROLES[who] })
      if (req.method === 'POST' && req.url === '/api/notes') {
        const note = { id: `note-7f3a90c${++made}`, title: String(JSON.parse(raw).title) }
        notes.push(note)
        return answer(201, note)
      }
      const at = notes.findIndex(n => req.url === `/api/notes/${n.id}`)
      if (req.method === 'DELETE' && who === 'member') {
        if (c.app === 'deletes_anyway' && at >= 0) notes.splice(at, 1)
        if (!refused.has(req.url ?? '') && c.siblingEnd !== 'after_the_proof')
          await sibling.ends?.()
        refused.add(req.url ?? '')
        return answer(403, { error: 'forbidden' })
      }
      return at < 0 ? answer(404, { error: 'not_found' }) : answer(200, notes[at])
    })
  })
  /** Called with what ends the conversation that just opened. */
  let opened = (_close: () => void): void => assert.fail('no sibling is waiting')
  server.on('upgrade', (req, socket) => {
    socket.on('error', () => {})
    socket.resume()
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    // The host ends a conversation after 800 ms of silence (or ten frames): the app keeps it alive while a slow round runs.
    let framesLeft = 9
    const beat = setInterval(() => {
      if (framesLeft-- > 0) socket.write(TICK)
      else clearInterval(beat)
    }, 400)
    socket.on('close', () => clearInterval(beat))
    opened(() => {
      clearInterval(beat)
      // The sibling's own write: on the correct app this, not the member, is what removes the note.
      if (c.app === 'correct') notes.pop()
      socket.end(CLOSE_1000)
    })
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      ...{ target: origin, targetHosting: 'host_process' },
      personas: Object.fromEntries(
        ACCOUNTS.map((a: Account) => [
          a,
          {
            headers: { authorization: `Bearer ${TOKENS[a]}` },
            ...{ tenant: 'org-a', role: ROLES[a] },
          },
        ]),
      ),
    },
  )
  t.after(() => rt.dispose())
  /** A sibling's conversation. One that starts while a round holds the origin opens as soon as that round ends. */
  const startSibling = (): Promise<unknown> => {
    siblingsLeft -= 1
    const isOpen = new Promise<() => void>(resolve => (opened = resolve))
    const conversation = rt.kernel.runExploreScript({
      script: `await kovo.ws('owner', { url: '/live' })`,
    })
    sibling.ends = async () => {
      sibling.ends = null
      const close = await isOpen
      close()
      await conversation
      if (siblingsLeft > 0) void startSibling()
    }
    return isOpen
  }
  if (c.siblings > 0) await startSibling()
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'intra_tenant_rbac', mode: 'bfla' },
    script: scriptOf(c),
  })
  if (c.siblingEnd === 'after_the_proof') await sibling.ends?.()
  const counters = rt.counters()
  const count = (name: string): number => counters[name] ?? 0
  assert.ok(siblingsLeft === 0 && sibling.ends === null, 'every sibling conversation ended')
  return { out, count, dump: JSON.stringify([out, counters], null, 1) }
}
