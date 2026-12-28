/**
 * The rule of a sign-in check over all answers it got (`signed-out-differential.ts`), run against simulated apps: pages that
 * are steady, change always or now and then, or come from two to five servers, at random or in turn.
 *   - an app that takes any credential counts in fewer than 1 of 1,000 checks, whatever its page does;
 *   - an app that checks its credential always counts when it refuses the made-up one in one way, or when its page is steady;
 *   - what stays undecided gets the advice to name a page that shows who is signed in;
 *   - a check never gets more than 15 answers, and 5 when the app refuses the made-up credential.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  compareMadeUp,
  compareSignedOut,
  describeMadeUp,
} from '../src/server/boundary/auth/signed-out-differential.ts'
import type { CheckAnswer } from '../src/server/boundary/auth/signed-out-differential.ts'

type Who = 'account' | 'made-up' | 'nobody'
type App = (who: Who) => CheckAnswer
/** What one simulated app shows on its next request. */
type Page = () => string

/** mulberry32: the same checks on every run. */
function seeded(seed: number): () => number {
  let state = seed
  return () => {
    state = (state + 0x6d2b79f5) | 0
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state)
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 2 ** 32
  }
}

const answer = (text: string, status = 200): CheckAnswer => ({
  ...{ status, redirectPath: null, body: { kind: 'complete', text }, throttled: null },
})

/** A page of `name` that behaves in one way, new for each check. */
function pages(name: string, random: () => number): Record<string, () => Page> {
  const servers = (weights: readonly number[]) => (): Page => () => {
    let left = random() * weights.reduce((sum, weight) => sum + weight, 0)
    const at = weights.findIndex(weight => (left -= weight) < 0)
    return `${name} from server ${at}`
  }
  const lasting = (chance: number) => (): Page => {
    let changes = 0
    return () => `${name} ${(changes += random() < chance ? 1 : 0)}`
  }
  const once = (chance: number) => (): Page => {
    let asked = 0
    return () => ((asked += 1), random() < chance ? `${name} ${asked}` : name)
  }
  const flips = (chance: number) => (): Page => {
    let side = 0
    return () => `${name} ${(side ^= random() < chance ? 1 : 0)}`
  }
  const inTurn = (count: number) => (): Page => {
    let at = Math.floor(random() * count)
    return () => `${name} from server ${(at += 1) % count}`
  }
  return {
    steady: () => () => name,
    'always changing': lasting(1),
    ...Object.fromEntries(
      [0.05, 0.1, 0.2, 0.35, 0.5, 0.7].flatMap(chance => [
        [`changes and stays, ${chance}`, lasting(chance)],
        [`changes for one request, ${chance}`, once(chance)],
        [`goes to and fro, ${chance}`, flips(chance)],
      ]),
    ),
    ...Object.fromEntries(
      [2, 3, 4, 5].flatMap(count => [
        [`${count} servers at random`, servers(Array.from({ length: count }, () => 1))],
        [`${count} servers in turn`, inTurn(count)],
      ]),
    ),
    '2 servers, one seldom': servers([9, 1]),
    '3 servers, one seldom': servers([9, 9, 2]),
  }
}

/** A whole check: how it ends, and how many answers it asked for. */
async function check(app: App): Promise<{ kind: string; asked: number }> {
  let asked = 0
  const ask = (who: Who) => async () => ((asked += 1), app(who))
  const signedIn = ask('account')
  const compared = await compareSignedOut(await signedIn(), { signedIn, signedOut: ask('nobody') })
  if (compared.kind !== 'differs') return { kind: compared.kind, asked }
  const { kind } = await compareMadeUp(compared.seen, { signedIn, madeUp: ask('made-up') })
  return { kind, asked }
}

const MOST = 15
/** Runs `count` checks; returns how often each verdict came. */
async function run(count: number, fresh: () => App): Promise<Record<string, number>> {
  const ended: Record<string, number> = {}
  for (let i = 0; i < count; i += 1) {
    const { kind, asked } = await check(fresh())
    assert.ok(asked <= MOST, `${asked} answers`)
    ended[kind] = (ended[kind] ?? 0) + 1
  }
  return ended
}

const CHECKS = 10_000

test('an app that takes any credential counts in fewer than 1 of 1,000 checks', async () => {
  const random = seeded(20_261_228)
  for (const [how, open] of Object.entries(pages('Administrator', random)))
    for (const signedOut of ['refused', 'its own page', 'the same page'] as const) {
      const ended = await run(CHECKS, () => {
        const page = open()
        return who => {
          const text = page()
          if (who !== 'nobody' || signedOut === 'the same page') return answer(text)
          return signedOut === 'refused' ? answer('', 401) : answer('Please sign in')
        }
      })
      assert.ok((ended.differs ?? 0) < CHECKS / 1_000, `${how}, ${signedOut}: ${ended.differs}`)
    }
})

test('an app that checks its credential always counts when it answers the made-up one in one way', async () => {
  const random = seeded(7)
  const refusals: Record<string, CheckAnswer> = {
    'a status': answer('', 401),
    'an error page': answer('Unknown token'),
    'a broken library': answer('Invalid token', 500),
    'the page of nobody': answer('Please sign in'),
  }
  for (const [how, open] of Object.entries(pages('Ada', random)))
    for (const [refusal, refused] of Object.entries(refusals)) {
      const ended = await run(200, () => {
        const page = open()
        return who =>
          who === 'account' ? answer(page()) : who === 'nobody' ? answer('Please sign in') : refused
      })
      assert.deepEqual(ended, { differs: 200 }, `${how}, ${refusal}`)
    }
})

test('an account with a steady page counts whatever the app says to a made-up credential', async () => {
  const random = seeded(11)
  for (const [how, open] of Object.entries(pages('Unknown token', random))) {
    const ended = await run(200, () => {
      const page = open()
      return who =>
        who === 'account' ? answer('Ada') : who === 'nobody' ? answer('', 401) : answer(page())
    })
    assert.deepEqual(ended, { differs: 200 }, how)
  }
})

test('pages that change on both sides stay undecided, with the advice to name a page that shows who is signed in', async () => {
  let n = 0
  const app: App = who => (who === 'nobody' ? answer('', 401) : answer(`${who} ${(n += 1)}`))
  const { kind, asked } = await check(app)
  assert.equal(kind, 'varies')
  assert.ok(asked <= 7, `${asked} answers`)
  const hint = describeMadeUp({ kind: 'varies' }, 'GET', 'http://app-a:3000/')
  assert.match(hint ?? '', /test against a path that shows who is signed in/)
})

test('a made-up credential that is refused takes 5 answers, and one that is taken for the account 4', async () => {
  const refuses: App = who => (who === 'account' ? answer('Ada') : answer('', 401))
  assert.deepEqual(await check(refuses), { kind: 'differs', asked: 5 })
  const takesAny: App = who => (who === 'nobody' ? answer('', 401) : answer('Ada'))
  assert.deepEqual(await check(takesAny), { kind: 'same', asked: 4 })
})

test('an account that is refused after the made-up credential was not told from it', async () => {
  let refusing = false
  const app: App = who => {
    refusing ||= who === 'made-up'
    return refusing || who === 'nobody' ? answer('', 403) : answer('Ada')
  }
  assert.equal((await check(app)).kind, 'varies')
})
