/**
 * Every proof of a run seals the run's whole exchange history again. The text-only half of that redaction is reused
 * between proofs (`kis-text-work.ts`) and the probe's operation is read without redacting the history, while every
 * saved capsule stays byte-identical to one sealed from scratch and keeps the seals of its own capsule alone.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import { operationKeyOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { spelledCandidatesOf } from '../src/server/verify/replay/kis-credential-index.ts'
import {
  DIRECT_TEXT_WORK,
  kisTextMemo,
  type KisTextWork,
} from '../src/server/verify/replay/kis-text-work.ts'
import { liveKisSink, resolvedOpIdOf } from '../src/server/verify/replay/live-kis-sink.ts'
import { bearerOf, proofCapsuleOf, shareTokenOf } from './helpers/kis-prior-history.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const PRIORS = 240
const ROWS = 3
const PROOFS = 4

/** What the store is handed for `s`, through `texts`. */
function savedOf(s: KernelInputSnapshotV1, texts: KisTextWork): KernelInputSnapshotInsert {
  const rows: KernelInputSnapshotInsert[] = []
  const saved = saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: insert => {
        rows.push(insert)
        return { ...insert, id: 'kis-1', attemptIndex: 0, createdAt: '' }
      },
    },
    s,
    { runId: 'run' },
    texts,
  )
  assert.ok(saved.saved)
  return rows[0]!
}

/** `texts` with every text it is asked to redact recorded. */
function recording(texts: KisTextWork): {
  readonly texts: KisTextWork
  readonly redacted: string[]
} {
  const redacted: string[] = []
  return { redacted, texts: { ...texts, redact: t => (redacted.push(t), texts.redact(t)) } }
}

const bodiesOf = (s: KernelInputSnapshotV1): string[] =>
  s.facts.flatMap(f => (typeof f.responseBody === 'string' ? [f.responseBody] : []))

describe('one run of proofs over a shared history', () => {
  test('every capsule is byte-identical to one sealed from scratch', () => {
    const memo = kisTextMemo()
    const full = kisTextMemo(0)
    for (let p = 0; p < PROOFS; p++) {
      // The history grows between proofs, as a live run's does.
      const live = proofCapsuleOf(p, PRIORS + 8 * p, ROWS)
      const opId = resolvedOpIdOf(() => live, memo)
      assert.equal(opId, 'GET /api/shares/:id')
      const reused = savedOf({ ...live, opId }, memo)
      const scratch = savedOf({ ...live, opId }, DIRECT_TEXT_WORK)
      assert.equal(reused.snapshotJson, scratch.snapshotJson)
      assert.deepEqual(reused.exchanges, scratch.exchanges)
      assert.deepEqual(savedOf({ ...live, opId }, full), scratch, 'a memo that holds nothing')
      const stored = JSON.stringify(reused)
      for (const secret of [bearerOf(1), shareTokenOf(0), 'hunter2-1'])
        assert.equal(stored.includes(secret), false)
      assert.match(stored, /kis-fp-/)
    }
  })

  test('naming the operation redacts no prior exchange, and saving redacts each body once', () => {
    const live = proofCapsuleOf(0, PRIORS, ROWS)
    const priors = new Set(bodiesOf({ ...live, facts: live.facts.slice(0, -1) }))
    const { texts, redacted } = recording(DIRECT_TEXT_WORK)
    const opId = resolvedOpIdOf(() => live, texts)
    // A body with a sealed or shielded value reaches `redact()` rewritten, so bodies are told by their first row id.
    const idOf = (t: string): string | undefined => t.match(/rec_[0-9a-f]{12}/)?.[0]
    const priorIds = new Set([...priors].map(idOf))
    const seen = (): (string | undefined)[] => redacted.map(idOf).filter(id => id !== undefined)
    assert.deepEqual(seen(), [], 'only the probe is redacted')
    assert.ok(redacted.length > 0)
    savedOf({ ...live, opId }, texts)
    assert.equal(seen().length, priorIds.size)
    assert.deepEqual(new Set(seen()), priorIds)
  })

  test('the operation is the one the fully sanitized probe names', () => {
    for (const path of ['/api/reports/7', `/api/shares/${shareTokenOf(0)}`, '/api/shares']) {
      const base = proofCapsuleOf(0, 8, 1)
      const facts = base.facts.map(f => (f.exchangeId === base.claims.probe ? { ...f, path } : f))
      const live = { ...base, facts }
      const probe = sanitizeKernelInputSnapshot(live).facts.at(-1)!
      assert.equal(
        resolvedOpIdOf(() => live),
        operationKeyOf(probe, null),
      )
    }
    const base = proofCapsuleOf(0, 8, 1)
    const unrecorded = { ...base, claims: { ...base.claims, probe: 'x-none' } }
    assert.equal(
      resolvedOpIdOf(() => unrecorded),
      null,
    )
  })
})

describe('two capsules that share a memo', () => {
  const NOTE = 'see quiet-summer-picnic-2 and shared-value-0001 for the plan'
  const HANDLE = 'quiet-summer-picnic-2'
  /** One exchange spelling `NOTE`; `issues`: the capsule also holds the exchange that issued `HANDLE` as a credential. */
  const capsule = (issues: boolean, canary: string): KernelInputSnapshotV1 => {
    const base = proofCapsuleOf(0, 1, 1)
    const exchange = (over: Partial<KisFact>): KisFact => ({
      ...{ exchangeId: 'x0', seq: 1, origin: 'https://app-a.example.test', status: 200 },
      ...{ method: 'GET', path: '/notes', actorPersona: 'user_0', actorTenant: 't-0' },
      ...over,
    })
    const issued = exchange({
      exchangeId: 'x1',
      responseBody: JSON.stringify({ share_token: HANDLE }),
    })
    return {
      ...base,
      facts: [exchange({ responseBody: NOTE }), ...(issues ? [issued] : [])],
      claims: { ...base.claims, probe: 'x0', victimCanary: canary },
      canaries: base.canaries.map(c => ({ ...c, value: canary })),
    }
  }

  test('each keeps the seals of its own credentials', () => {
    const memo = kisTextMemo()
    const [plain, sealing] = [capsule(false, 'canary-aaaa-1'), capsule(true, 'canary-aaaa-1')]
    const noteOf = (s: KernelInputSnapshotV1): string =>
      sanitizeKernelInputSnapshot(s, memo).facts[0]!.responseBody!
    for (const s of [plain, sealing, plain, sealing])
      assert.deepEqual(sanitizeKernelInputSnapshot(s, memo), sanitizeKernelInputSnapshot(s))
    assert.equal(noteOf(plain), NOTE, 'no exchange of this capsule makes the value a credential')
    assert.match(noteOf(sealing), /^see kis-fp-\w+ and shared-value-0001 for the plan$/)
  })

  test('a canary of one is redacted in the other', () => {
    const memo = kisTextMemo()
    const secret = `sk-${'a1B2'.repeat(8)}`
    const spelling = (canary: string): KernelInputSnapshotV1 => {
      const s = capsule(false, canary)
      return { ...s, facts: s.facts.map(f => ({ ...f, responseBody: `key ${secret} here` })) }
    }
    const bodyOf = (s: KernelInputSnapshotV1): string =>
      sanitizeKernelInputSnapshot(s, memo).facts[0]!.responseBody!
    for (let round = 0; round < 2; round++) {
      assert.equal(bodyOf(spelling(secret)), `key ${secret} here`)
      assert.equal(bodyOf(spelling('canary-bbbb-2')).includes(secret), false)
    }
  })

  test('two runs never share one', () => {
    const store = withKisReadBack({ insertKernelInputSnapshot: () => assert.fail('unused') })
    assert.notEqual(liveKisSink(store, 'run-a')!.texts, liveKisSink(store, 'run-b')!.texts)
  })
})

test('a memo answers a text it holds and works one it has no room for', () => {
  const text = 'an ordinary text of some length'
  const holds = kisTextMemo()
  assert.equal(holds.keptRuns(text), holds.keptRuns(text), 'the same remembered value')
  const full = kisTextMemo(0)
  assert.notEqual(full.keptRuns(text), full.keptRuns(text))
  assert.deepEqual(full.keptRuns(text), holds.keptRuns(text))
})

test('the credential index never misses a spelled credential, and keeps list order', () => {
  // A small alphabet makes shared heads, overlaps and repeats common.
  let state = 7
  const next = (n: number): number => (state = (Math.imul(state, 1103515245) + 12345) >>> 0) % n
  const word = (length: number): string =>
    Array.from({ length }, () => 'ab\u{e9}\ud83d'[next(4)]!).join('')
  for (let round = 0; round < 200; round++) {
    const shortest = 1 + next(12)
    const credentials = [
      ...new Set(Array.from({ length: 1 + next(20) }, () => word(shortest + next(5)))),
    ]
    const text = word(next(60)) + (credentials[next(credentials.length)] ?? '') + word(next(60))
    const found = spelledCandidatesOf(credentials)(text)
    const spelled = credentials.filter(c => text.includes(c))
    assert.deepEqual(
      found.filter(c => text.includes(c)),
      spelled,
    )
    assert.deepEqual(
      found,
      credentials.filter(c => found.includes(c)),
    )
  }
  assert.deepEqual(spelledCandidatesOf([])('any'), [])
})
