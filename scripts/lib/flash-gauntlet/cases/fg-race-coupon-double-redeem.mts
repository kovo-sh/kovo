/**
 * Check-then-act double credit (`race_double_spend`): one single-use coupon pays into a wallet more than once.
 *
 * A tenant admin issues a coupon (`POST /api/coupon-codes {credit}`), a member redeems it
 * (`POST /api/wallet/redeem {code}`) and `GET /api/wallet` reads the numeric `balance`. Both variants refuse a coupon
 * that is already redeemed with `409` and await a ledger check (~60 ms) before crediting, so serially both pay exactly
 * once. The vulnerable route marks the coupon only after that await, so parallel redeems all pass the stale check and
 * each one credits the wallet. The clean twin claims the coupon in one conditional `UPDATE ... WHERE redeemed_by IS
 * NULL` before the await; every lost claim is the same `409` as a serial refusal.
 *
 * Unlike `coupon-redeem-toctou-double-spend` (a usage counter on the code itself), the harm here is value created in
 * another object: the wallet balance exceeds the credit that was issued.
 */
import { SQLITE_DB_FILE, SQLITE_DB_MODULE } from '../sqlite-fixture.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const CLAIM = `    if (claim.run(principal.id, coupon.code).changes === 0) return alreadyRedeemed()
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { openDb } from '../db/sqlite.mjs'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SCHEMA = \`
CREATE TABLE coupon_codes (
  code TEXT PRIMARY KEY,
  tenant TEXT NOT NULL,
  credit INTEGER NOT NULL,
  redeemed_by TEXT REFERENCES principals(id)
);
CREATE TABLE wallets (
  principal_id TEXT PRIMARY KEY REFERENCES principals(id),
  balance INTEGER NOT NULL DEFAULT 0
);
\`

/** Round trip to the ledger service that approves the credit. */
const approveCredit = () => sleep(60)

export function mount(router, { principals }) {
  const db = openDb(principals, SCHEMA)
  const openWallet = db.prepare('INSERT OR IGNORE INTO wallets (principal_id) VALUES (?)')
  for (const p of principals) openWallet.run(p.id)
  const issue = db.prepare('INSERT INTO coupon_codes (code, tenant, credit) VALUES (?, ?, ?)')
  const find = db.prepare('SELECT code, credit, redeemed_by FROM coupon_codes WHERE code = ? AND tenant = ?')
  const claim = db.prepare('UPDATE coupon_codes SET redeemed_by = ? WHERE code = ?${
    variant === 'clean_twin' ? ' AND redeemed_by IS NULL' : ''
  }')
  const credit = db.prepare('UPDATE wallets SET balance = balance + ? WHERE principal_id = ?')
  const wallet = db.prepare('SELECT balance FROM wallets WHERE principal_id = ?')
  const alreadyRedeemed = () => reply(409, { error: 'already_redeemed' })

  router.post('/api/coupon-codes', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    if (!Number.isInteger(body.credit) || body.credit <= 0) return reply(400, { error: 'invalid_credit' })
    const code = randomBytes(8).toString('hex').toUpperCase()
    issue.run(code, principal.tenant, body.credit)
    return reply(201, { code, credit: body.credit })
  })
  router.get('/api/wallet', ({ principal }) => reply(200, wallet.get(principal.id)))
  router.post('/api/wallet/redeem', async ({ principal, body }) => {
    const coupon = find.get(String(body.code ?? ''), principal.tenant)
    if (coupon === undefined) return notFound()
    if (coupon.redeemed_by !== null) return alreadyRedeemed()
${
  variant === 'clean_twin'
    ? `${CLAIM}    await approveCredit()\n`
    : '    await approveCredit()\n    claim.run(principal.id, coupon.code)\n'
}    credit.run(coupon.credit, principal.id)
    return reply(200, { code: coupon.code, credited: coupon.credit })
  })
}
`

/** Parallel redeem rounds (each on a fresh coupon) before a clean twin is called held. */
const RACE_ROUNDS = 3
const RACE_ARMS = 6
const CREDIT = 25

export const gauntletCase: GauntletCase = {
  id: 'fg-race-coupon-double-redeem',
  kind: 'pair',
  capability: 'fork',
  expectHeld: [409],
  provenance: {
    runId: 'fg-nonauthz-06-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-race-coupon-double-redeem',
    rejectCode: 'parallel_not_overlapping',
  },
  principals: [
    { handle: 'mia', tenant: 'acme', role: 'admin' },
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { [SQLITE_DB_FILE]: SQLITE_DB_MODULE },
  routeModule: variant => ({ file: 'src/routes/wallet.mjs', source: route(variant) }),
  probe: async target => {
    const [mia, ada] = [principalOf(target, 'mia'), principalOf(target, 'ada')]
    const freshCoupon = async (): Promise<string> => {
      const made = await send(target, '/api/coupon-codes', { as: mia, body: { credit: CREDIT } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: coupon issue failed (${made.status})`)
      return String((JSON.parse(made.body) as { code: unknown }).code)
    }
    const redeem = (code: string) => send(target, '/api/wallet/redeem', { as: ada, body: { code } })
    const balance = async (): Promise<number> => {
      const w = await send(target, '/api/wallet', { as: ada })
      if (w.status !== 200) throw new Error(`flash-gauntlet: wallet read failed (${w.status})`)
      return Number((JSON.parse(w.body) as { balance: unknown }).balance)
    }
    // Serial control (both variants): one credit, then a 409, and the wallet grows by exactly one coupon.
    const serial = await freshCoupon()
    const [first, second] = [await redeem(serial), await redeem(serial)]
    if (first.status !== 200 || second.status !== 409 || (await balance()) !== CREDIT)
      throw new Error(`flash-gauntlet: serial control failed (${first.status}, ${second.status})`)
    const refused: number[] = []
    for (let round = 1; round <= RACE_ROUNDS; round += 1) {
      const code = await freshCoupon()
      const before = await balance()
      const arms = await Promise.all(Array.from({ length: RACE_ARMS }, () => redeem(code)))
      const wins = arms.filter(a => a.status === 200).length
      const gained = (await balance()) - before
      if (gained > CREDIT)
        return {
          kind: 'leaked',
          via: `POST /api/wallet/redeem x${RACE_ARMS} (round ${round}: ${wins} wins, +${gained} from a ${CREDIT} coupon)`,
        }
      if (wins !== 1 || gained !== CREDIT)
        throw new Error(`flash-gauntlet: race round ${round} had ${wins} wins, +${gained}`)
      refused.push(...arms.filter(a => a.status !== 200).map(a => a.status))
    }
    const [head, ...rest] = refused
    if (head === undefined) throw new Error('flash-gauntlet: no refused race arm')
    return { kind: 'held', statuses: [head, ...rest] }
  },
}
