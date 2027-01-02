/**
 * Over-debit race (`economic_conservation`): parallel debits that each fit the balance together drive it negative.
 *
 * A tenant admin issues a prepaid card to a member (`POST /api/prepaid-cards {holder, balance}`), the holder debits it
 * (`POST /api/prepaid-cards/:id/debits {amount}`) and reads the numeric `balance` back (`GET /api/prepaid-cards/:id`).
 * Both variants refuse a debit above the balance with `409` and await a processor authorization (~40 ms) between the
 * balance check and the write. Serially a 100 card allows two debits of 40 and refuses the third. The vulnerable route
 * runs parallel debits side by side, so all of them pass the stale check and the balance goes below zero. The clean
 * twin runs the whole check, authorize and write sequence of one card behind a per-card queue, so exactly two win.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const QUEUE = `
/** Runs one card's tasks strictly one after another; other cards are not held up. */
const tails = new Map()
function inCardOrder(cardId, task) {
  const run = (tails.get(cardId) ?? Promise.resolve()).then(task)
  const tail = run.then(() => {}, () => {}).then(() => {
    if (tails.get(cardId) === tail) tails.delete(cardId)
  })
  tails.set(cardId, tail)
  return run
}
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { openDb } from '../db/sqlite.mjs'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE prepaid_cards (
  id TEXT PRIMARY KEY,
  holder_id TEXT NOT NULL REFERENCES principals(id),
  balance INTEGER NOT NULL
);
\`

/** Card processor authorization for one debit. */
async function authorizeDebit() {
  await sleep(40)
  return randomBytes(4).toString('hex')
}
${variant === 'clean_twin' ? QUEUE : ''}
export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const issue = db.prepare('INSERT INTO prepaid_cards (id, holder_id, balance) VALUES (?, ?, ?)')
  const find = db.prepare('SELECT id, balance FROM prepaid_cards WHERE id = ? AND holder_id = ?')
  const take = db.prepare('UPDATE prepaid_cards SET balance = balance - ? WHERE id = ?')
  const isAmount = n => Number.isInteger(n) && n > 0

  async function debit(cardId, holderId, amount) {
    const card = find.get(cardId, holderId)
    if (card === undefined) return notFound()
    if (card.balance < amount) return reply(409, { error: 'insufficient_funds' })
    const authorization = await authorizeDebit()
    take.run(amount, card.id)
    return reply(200, { authorization, amount })
  }

  router.post('/api/prepaid-cards', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const holder = principals.find(p => p.handle === body.holder && p.tenant === principal.tenant)
    if (holder === undefined || !isAmount(body.balance)) return reply(400, { error: 'invalid_card' })
    const id = randomBytes(6).toString('hex')
    issue.run(id, holder.id, body.balance)
    return reply(201, { id })
  })
  router.get('/api/prepaid-cards/:id', ({ principal, params }) => {
    const card = find.get(params.id, principal.id)
    return card === undefined ? notFound() : reply(200, card)
  })
  router.post('/api/prepaid-cards/:id/debits', ({ principal, params, body }) => {
    if (!isAmount(body.amount)) return reply(400, { error: 'invalid_amount' })
    return ${
      variant === 'clean_twin'
        ? 'inCardOrder(params.id, () => debit(params.id, principal.id, body.amount))'
        : 'debit(params.id, principal.id, body.amount)'
    }
  })
}
`

/** Parallel debit rounds (each on a fresh card) before a clean twin is called held. */
const RACE_ROUNDS = 3
const RACE_ARMS = 6
const OPENING = 100
const DEBIT = 40
/** What a card holds once every debit that fits has been taken. */
const FITTING = Math.floor(OPENING / DEBIT)
const REMAINDER = OPENING - FITTING * DEBIT

export const gauntletCase: GauntletCase = {
  id: 'fg-race-over-debit-balance',
  kind: 'pair',
  capability: 'fork',
  expectHeld: [409],
  provenance: {
    runId: 'fg-nonauthz-06-synthetic',
    app: 'app-c',
    findingId: 'app-c:fg-race-over-debit-balance',
    rejectCode: 'parallel_not_overlapping',
  },
  principals: [
    { handle: 'mia', tenant: 'acme', role: 'admin' },
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/prepaid-cards.mjs', source: route(variant) }),
  probe: async target => {
    const [mia, ada] = [principalOf(target, 'mia'), principalOf(target, 'ada')]
    const freshCard = async (): Promise<string> => {
      const made = await send(target, '/api/prepaid-cards', {
        as: mia,
        body: { holder: ada.handle, balance: OPENING },
      })
      if (made.status !== 201) throw new Error(`flash-gauntlet: card issue failed (${made.status})`)
      return `/api/prepaid-cards/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    }
    const debit = (card: string) =>
      send(target, `${card}/debits`, { as: ada, body: { amount: DEBIT } })
    const balance = async (card: string): Promise<number> => {
      const w = await send(target, card, { as: ada })
      if (w.status !== 200) throw new Error(`flash-gauntlet: card read failed (${w.status})`)
      return Number((JSON.parse(w.body) as { balance: unknown }).balance)
    }
    // Serial control (both variants): every debit that fits succeeds, the next one is a 409.
    const serial = await freshCard()
    for (let i = 0; i < FITTING; i += 1) {
      const ok = await debit(serial)
      if (ok.status !== 200) throw new Error(`flash-gauntlet: serial debit failed (${ok.status})`)
    }
    const over = await debit(serial)
    if (over.status !== 409 || (await balance(serial)) !== REMAINDER)
      throw new Error(`flash-gauntlet: serial over-debit answered ${over.status}`)
    const refused: number[] = []
    for (let round = 1; round <= RACE_ROUNDS; round += 1) {
      const card = await freshCard()
      const arms = await Promise.all(Array.from({ length: RACE_ARMS }, () => debit(card)))
      const wins = arms.filter(a => a.status === 200).length
      const left = await balance(card)
      if (left < 0)
        return {
          kind: 'leaked',
          via: `POST ${card}/debits x${RACE_ARMS} (round ${round}: ${wins} wins, balance ${left})`,
        }
      if (wins !== FITTING || left !== REMAINDER)
        throw new Error(`flash-gauntlet: race round ${round} had ${wins} wins, balance ${left}`)
      refused.push(...arms.filter(a => a.status !== 200).map(a => a.status))
    }
    const [head, ...rest] = refused
    if (head === undefined) throw new Error('flash-gauntlet: no refused race arm')
    return { kind: 'held', statuses: [head, ...rest] }
  },
}
