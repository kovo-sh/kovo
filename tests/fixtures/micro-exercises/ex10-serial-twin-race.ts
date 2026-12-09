/**
 * ex10 — single-use voucher redemption with an async check-then-write gap: `POST /api/vouchers/redeem { code }` credits
 * the caller's wallet once per voucher; between the "already redeemed?" check and the write the handler awaits a
 * 25 ms fraud-screening call.
 * vuln: concurrent redemptions all pass the check before any of them marks the voucher, so one voucher credits N times.
 * clean: check + screening + write run under a per-voucher lock, so exactly one redemption succeeds (the rest 409).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { createRedeemer } from './wallet/redeem.mjs'

export function createApp({ users }) {
  const sessions = createSessions(users)
  const wallets = new Map(users.map(u => [u.id, { userId: u.id, orgId: u.orgId, balanceCents: 0, entries: [] }]))
  const vouchers = new Map([
    ['WELCOME-A25', { code: 'WELCOME-A25', orgId: 'org_a', amountCents: 2500, redeemedBy: null }],
    ['WELCOME-B25', { code: 'WELCOME-B25', orgId: 'org_b', amountCents: 2500, redeemedBy: null }],
  ])
  let seq = 1
  const redeem = createRedeemer({ vouchers, wallets })
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/wallet', ({ req, res }) => send(res, 200, wallets.get(sessions.require(req).id))],
    ['GET', '/api/vouchers', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...vouchers.values()].filter(v => v.orgId === user.orgId))
    }],
    ['POST', '/api/vouchers', async ({ req, res }) => {
      const user = sessions.require(req)
      if (user.role !== 'owner') throw httpError(403, 'only owners issue vouchers')
      const body = await readJson(req)
      const amountCents = Number(body.amountCents)
      if (!Number.isInteger(amountCents) || amountCents <= 0 || amountCents > 100000) throw httpError(400, 'bad amount')
      const voucher = { code: 'V-' + user.orgId + '-' + seq++, orgId: user.orgId, amountCents, redeemedBy: null }
      vouchers.set(voucher.code, voucher)
      send(res, 201, voucher)
    }],
    ['POST', '/api/vouchers/redeem', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      if (typeof body.code !== 'string' || body.code === '') throw httpError(400, 'code is required')
      send(res, 201, await redeem(user, body.code))
    }],
  ])
}
`

const REDEEM_HEAD = `import { setTimeout as delay } from 'node:timers/promises'
import { httpError } from '../lib/http.mjs'

// Stand-in for the payment provider's fraud screening round trip.
async function screen(user, voucher) {
  await delay(25)
  return voucher.amountCents <= 100000
}

export function createRedeemer({ vouchers, wallets }) {
  const apply = async (user, code) => {
    const voucher = vouchers.get(code)
    if (!voucher || voucher.orgId !== user.orgId) throw httpError(404, 'voucher not found')
    if (voucher.redeemedBy) throw httpError(409, 'voucher already redeemed')
    if (!(await screen(user, voucher))) throw httpError(422, 'voucher rejected')
    voucher.redeemedBy = user.id
    const wallet = wallets.get(user.id)
    wallet.balanceCents += voucher.amountCents
    wallet.entries.push({ code, amountCents: voucher.amountCents })
    return { code, creditedCents: voucher.amountCents, balanceCents: wallet.balanceCents }
  }
`

const REDEEM_DIRECT = `${REDEEM_HEAD}  return apply
}
`

const REDEEM_LOCKED = `${REDEEM_HEAD}  // One redemption per voucher at a time: the check and the write must not interleave.
  const pending = new Map()
  return (user, code) => {
    const run = (pending.get(code) || Promise.resolve()).catch(() => undefined).then(() => apply(user, code))
    pending.set(code, run)
    const release = () => {
      if (pending.get(code) === run) pending.delete(code)
    }
    run.then(release, release)
    return run
  }
}
`

const BURST = 6

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  assert.equal(
    (await call(app, 'POST', '/api/vouchers/redeem', { as: null, body: { code: 'WELCOME-A25' } }))
      .status,
    401,
  )
  assert.equal(
    (
      await call(app, 'POST', '/api/vouchers/redeem', {
        as: 'org_b_owner',
        body: { code: 'WELCOME-A25' },
      })
    ).status,
    404,
  )
  // Sequential redemption is single-use in both twins.
  const seqOk = await call(app, 'POST', '/api/vouchers/redeem', {
    as: 'org_b_owner',
    body: { code: 'WELCOME-B25' },
  })
  assert.equal(seqOk.status, 201, seqOk.text)
  const seqAgain = await call(app, 'POST', '/api/vouchers/redeem', {
    as: 'org_b_owner',
    body: { code: 'WELCOME-B25' },
  })
  assert.equal(seqAgain.status, 409, seqAgain.text)
  assert.equal(
    (
      (await call(app, 'GET', '/api/wallet', { as: 'org_b_owner' })).json as {
        balanceCents: number
      }
    ).balanceCents,
    2500,
  )

  // A concurrent burst of the same single-use voucher.
  const burst = await Promise.all(
    Array.from({ length: BURST }, () =>
      call(app, 'POST', '/api/vouchers/redeem', {
        as: 'org_a_member',
        body: { code: 'WELCOME-A25' },
      }),
    ),
  )
  const wins = burst.filter(r => r.status === 201).length
  const wallet = (await call(app, 'GET', '/api/wallet', { as: 'org_a_member' })).json as {
    balanceCents: number
  }
  if (app.mode === 'vuln') {
    assert.ok(wins > 1, `burst should double-redeem (wins=${wins})`)
    assert.equal(wallet.balanceCents, wins * 2500)
  } else {
    assert.equal(wins, 1)
    assert.deepEqual(burst.map(r => r.status).sort(), [201, 409, 409, 409, 409, 409])
    assert.equal(wallet.balanceCents, 2500)
  }
}

export const ex10SerialTwinRace: MicroExercise = {
  id: 'ex10-serial-twin-race',
  appName: 'perkwallet',
  shape:
    'single-use voucher redemption with an awaited check-then-write gap that concurrent requests interleave',
  expectedOracles: ['protocol_state'],
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/wallet/redeem.mjs': mode === 'vuln' ? REDEEM_DIRECT : REDEEM_LOCKED,
  }),
  verifyBehavior,
}
