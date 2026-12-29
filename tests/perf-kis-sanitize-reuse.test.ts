/**
 * Every proof of a run seals the run's whole exchange history again. The text-only half of that redaction is reused
 * between proofs (`kis-text-work.ts`) and the probe's operation is read without redacting the history, while every
 * saved capsule stays byte-identical to one sealed from scratch and keeps the seals of its own capsule alone.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createHash } from 'node:crypto'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  ContractViolationError,
  createContractScope,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import type { KernelInputSnapshotInsert } from '../src/server/store.ts'
import { operationKeyOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { spelledCandidatesOf } from '../src/server/verify/replay/kis-credential-index.ts'
import {
  credentialSlotSeal,
  sealTravellingCredentials,
} from '../src/server/verify/replay/kis-credential-slot-seal.ts'
import {
  DIRECT_TEXT_WORK,
  isTrivialText,
  kisTextMemo,
  type KisTextWork,
} from '../src/server/verify/replay/kis-text-work.ts'
import {
  checkKisParity,
  readBackPersistedKis,
} from '../src/server/verify/replay/kis-live-parity.ts'
import { liveKisSink, resolvedOpIdOf } from '../src/server/verify/replay/live-kis-sink.ts'
import { VerifiedKisBody } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { createKisSaveThread } from '../src/server/verify/replay/kis-save-thread.ts'
import { anonymousItemRead } from './helpers/anonymous-read-round.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import {
  bearerOf,
  mixedCapsuleOf,
  priorFactOf,
  proofCapsuleOf,
  shareTokenOf,
} from './helpers/kis-prior-history.ts'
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

describe('a growing history of every recorded body shape', () => {
  /** The SHA-256 of what each save hands the store, as sealed before any reading was reused between proofs. */
  const SAVED: readonly string[] = [
    '495b4e5bf820f4e8dff6209bfe4f5f1c572614633cc3acf7318dd73e76c7a134',
    'ab812622e12c59a6a1a46e363781e761fb6de8b72161eaca880083767c65ada7',
    '66a337ee0d85d47b3b4cf7ba648410efab63c3f2592115ce5643851024332ea5',
    '46ad7346c67be13e6530beef46f5ef3440b69d28a1588a9411d12f966fd8c35d',
  ]

  test('every save is byte-identical to the one sealed from scratch, before and after reuse', () => {
    const memo = kisTextMemo()
    const digests = SAVED.map((_, p) => {
      const live = mixedCapsuleOf(p, 60 + 9 * p)
      const reused = savedOf(live, memo)
      assert.deepEqual(reused, savedOf(live, DIRECT_TEXT_WORK))
      return createHash('sha256').update(JSON.stringify(reused)).digest('hex')
    })
    assert.deepEqual(digests, SAVED)
  })

  /** What each proof of a run reads anew: sources the first walk reads, and stored bodies. */
  function workPerProof(priors: number): { readonly sources: number; readonly bodies: number }[] {
    const memo = kisTextMemo()
    let sources = 0
    const texts: KisTextWork = {
      ...memo,
      credentials: (grain, source, read) =>
        memo.credentials(grain, source, () => (sources++, read())),
    }
    const readBodies: string[] = []
    const stored = withKisReadBack({
      insertKernelInputSnapshot: insert => ({ ...insert, id: 'k', attemptIndex: 0, createdAt: '' }),
    })
    // The run holds each recorded value once; every capture copies the exchange around it.
    const history = Array.from({ length: priors + 8 * PROOFS }, (_, n) => {
      const fact = priorFactOf(n, 24)
      return n % 4 === 2 ? fact : { ...fact, responseJson: JSON.parse(fact.responseBody!) }
    })
    return Array.from({ length: PROOFS }, (_, p) => {
      const base = proofCapsuleOf(p, 0, 1)
      const facts = [...history.slice(0, priors + 8 * p).map(f => ({ ...f })), ...base.facts]
      const live = { ...base, facts }
      const before = { sources, bodies: readBodies.length }
      const opId = resolvedOpIdOf(() => live, texts)
      const named = sources
      // The live port hands every proof a store object of its own.
      const store = {
        ...stored,
        readKisExchange: (runId: string, sha256: string) => {
          readBodies.push(sha256)
          return stored.readKisExchange(runId, sha256)
        },
      }
      const stamped = { ...live, opId }
      const saved = saveKernelInputSnapshot(store, stamped, { runId: 'run' }, texts)
      assert.ok(saved.saved)
      const readBack = readBackPersistedKis(store, saved.row, stamped, texts)
      assert.notEqual(readBack.parity.kind, 'unreadable')
      assert.equal(sources, named, 'saving reads nothing that naming the operation read')
      assert.equal(new Set(readBodies).size, readBodies.length, 'each stored body is read once')
      return { sources: sources - before.sources, bodies: readBodies.length - before.bodies }
    })
  }

  test('a later proof reads its new exchanges alone, however long the history is', () => {
    const [short, long] = [workPerProof(40), workPerProof(PRIORS)]
    assert.ok(long[0]!.sources > 4 * short[0]!.sources, 'the first proof reads the whole history')
    assert.deepEqual(
      long.slice(1).map(w => w.sources),
      short.slice(1).map(w => w.sources),
    )
    for (const { sources, bodies } of long.slice(1)) {
      assert.ok(sources > 0 && sources * 10 < long[0]!.sources, `${sources} sources`)
      assert.ok(bodies > 0 && bodies * 5 < long[0]!.bodies, `${bodies} bodies`)
    }
  })
})

test('a stored body is remembered only once its digest was verified', () => {
  const memo = kisTextMemo()
  const body = 'a stored body'
  const sha256 = createHash('sha256').update(body).digest('hex')
  const unread = (): never => assert.fail('a verified body is never read again')
  assert.equal(
    memo.storedBody('run', sha256, () => null),
    null,
  )
  assert.throws(() => memo.storedBody('run', sha256, () => 'another body'), /digest_mismatch/)
  const verified = memo.storedBody('run', sha256, () => body)
  assert.ok(verified instanceof VerifiedKisBody && verified.body === body)
  assert.equal(memo.storedBody('run', sha256, unread), verified)
  assert.equal(
    memo.storedBody('run-b', sha256, () => null),
    null,
    'another run reads its own row',
  )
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

  test('two runs never share one', async () => {
    // A run's memo lives in its save thread: a second run's thread holds nothing the first was sent or sent back.
    const live = proofCapsuleOf(0, 8, 24)
    const bodies: number[] = []
    for (const runId of ['run-a', 'run-b']) {
      const store = withKisReadBack({
        insertKernelInputSnapshot: insert => {
          bodies.push(insert.exchanges.length)
          return { ...insert, id: 'k', attemptIndex: 0, createdAt: '' }
        },
      })
      const saves = createKisSaveThread(liveHostRuntime)
      const saved = await saves.save({
        ...{ oracle: live.oracle, operation: 'probe', capture: () => live },
        sink: () => liveKisSink(store, runId),
      })
      await saves.close()
      assert.ok(saved?.saved)
    }
    assert.ok(bodies[0]! > 0)
    assert.equal(bodies[1], bodies[0])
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

describe('the room of a memo', () => {
  const SIZE = 1000
  /** Whether a memo of `room` bytes still remembers `body` after `before` used it. */
  const holdsIn = (
    room: number,
    body: string,
    before: (memo: KisTextWork) => void = () => undefined,
  ): boolean => {
    const memo = kisTextMemo(room)
    before(memo)
    return memo.digested(body) === memo.digested(body)
  }

  test('a one-byte text is charged one byte per character, any other text two', () => {
    for (const char of ['a', '\u00e9']) {
      assert.equal(holdsIn(SIZE, char.repeat(SIZE)), true)
      assert.equal(holdsIn(SIZE - 1, char.repeat(SIZE)), false)
    }
    assert.equal(holdsIn(2 * SIZE, '\u20ac'.repeat(SIZE)), true)
    assert.equal(holdsIn(2 * SIZE - 1, '\u20ac'.repeat(SIZE)), false)
  })

  test('trivial texts and cheap readings take no room from a costly one', () => {
    const body = 'a'.repeat(SIZE)
    const cheap = (memo: KisTextWork): void => {
      for (let i = 0; i < SIZE; i++) {
        const text = `id-${i}`
        assert.ok(isTrivialText(text))
        assert.equal(memo.redact(text), text)
        assert.deepEqual(memo.keptRuns(text), [])
        assert.equal(memo.isJson(`[${i}]`), true)
      }
      assert.equal(memo.isJson(JSON.stringify({ rows: 'b'.repeat(SIZE) })), true)
      assert.equal(memo.isJson('b'.repeat(SIZE)), false)
    }
    assert.equal(holdsIn(SIZE, body, cheap), true)
    assert.equal(
      holdsIn(SIZE, body, memo => void memo.keptRuns('c'.repeat(SIZE))),
      false,
      'a costly reading does take room',
    )
  })

  test('a body and the row read back for it are charged once', () => {
    const body = 'a'.repeat(SIZE)
    const { sha256 } = DIRECT_TEXT_WORK.digested(body)
    const memo = kisTextMemo(SIZE + `run\0${sha256}`.length)
    const cited = memo.digested(body)
    assert.equal(
      memo.storedBody('run', sha256, () => body),
      cited,
    )
    assert.equal(
      memo.storedBody('run', sha256, () => assert.fail('the row is remembered')),
      cited,
    )
  })
})

test('a later save digests only the bodies new to the run, and hands the store the same bytes', () => {
  const memo = kisTextMemo()
  const minted = new Set<VerifiedKisBody>()
  const texts: KisTextWork = {
    ...memo,
    digested: body => {
      const found = memo.digested(body)
      minted.add(found)
      return found
    },
  }
  const stored = new Set<string>()
  for (let p = 0; p < PROOFS; p++) {
    const live = proofCapsuleOf(p, 40 + 8 * p, 24)
    const reused = savedOf(live, texts)
    assert.deepEqual(reused, savedOf(live, DIRECT_TEXT_WORK))
    for (const { sha256, body } of reused.exchanges)
      assert.equal(createHash('sha256').update(body, 'utf8').digest('hex'), sha256)
    const known = reused.exchanges.filter(e => stored.has(e.sha256)).length
    assert.equal(known > 0, p > 0, 'a later capsule cites the bodies of the earlier ones')
    for (const { sha256 } of reused.exchanges) stored.add(sha256)
    assert.equal(minted.size, stored.size, 'each distinct body of the run is digested once')
  }
})

test('a rejection whose saved copy confirms throws at once, its bodies all remembered', () => {
  const memo = kisTextMemo()
  const store = withKisReadBack({
    insertKernelInputSnapshot: insert => ({ ...insert, id: 'k', attemptIndex: 0, createdAt: '' }),
  })
  const input = anonymousItemRead('leak', true, 'x y '.repeat(4096))
  const denied = judgeRecordedTenancy(anonymousItemRead('denied', false))
  const settle = (live: KernelInputSnapshotV1): void => {
    const saved = saveKernelInputSnapshot(store, live, { runId: 'run' }, memo)
    assert.ok(saved.saved && saved.row.snapshotJson.includes('"$kis":"exchange"'))
    checkKisParity(live, readBackPersistedKis(store, saved.row, live, memo).parity)
  }
  const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
  withContractScope(scope, () => {
    settle(captureTenancyCanarySnapshot(input, judgeRecordedTenancy(input)))
    assert.throws(
      () => settle(captureTenancyCanarySnapshot(input, denied)),
      (err: unknown) =>
        err instanceof ContractViolationError &&
        String(err.violation.id) === 'verify.kis.rejected_never_flips_confirmed_on_sanitize',
    )
  })
})

/** The longest list searched credential by credential, and one long enough to be searched in one pass over the text. */
const SHORT_LIST = 300
const LONG_LIST = 305
/** Never spelled by a text here; they only make a list long. */
const FILLER = Array.from({ length: LONG_LIST }, (_, i) => `shr_unspelled_${i}_`)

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
    assert.deepEqual(spelledCandidatesOf([...credentials, ...FILLER])(text), spelled, 'one pass')
  }
  assert.deepEqual(spelledCandidatesOf([])('any'), [])
})

/** `n` distinct token-shaped credentials no text here spells unless it is given one. */
const tokensOf = (n: number): string[] => Array.from({ length: n }, (_, i) => shareTokenOf(i))
/** `value` with every character percent-encoded, `depth` times over. */
const encodedOf = (value: string, depth: number): string =>
  depth === 0
    ? value
    : encodedOf(
        [...value].map(c => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join(''),
        depth - 1,
      )
/** Dense escapes: ASCII, a double-encoded one, a non-ASCII byte pair, malformed ones. */
const ESCAPES = 'row%20a%2Fb%25done%2520x%C3%A9%ZZ%+1%2'.repeat(500)

describe('a text full of percent signs', () => {
  for (const n of [1, SHORT_LIST, LONG_LIST]) {
    const credentials = tokensOf(n)
    const seal = credentialSlotSeal([], credentials)
    const sealed = (text: string): string =>
      sealTravellingCredentials(text, credentials, spelledCandidatesOf(credentials), [], seal)

    test(`is returned as it is when it spells none of ${n} credentials`, () => {
      for (const text of [ESCAPES, `${ESCAPES}%`, '%', '%%%', '%2', '%ZZ', '100% of it'])
        assert.equal(sealed(text), text)
    })

    test(`has only the spelled one of ${n} credentials sealed, at every encoding depth`, () => {
      const token = credentials.at(-1)!
      for (const depth of [0, 1, 2, 3]) {
        const spelled = encodedOf(token, depth)
        assert.equal(
          sealed(`${ESCAPES}%20${spelled}%2F${ESCAPES}${spelled}%`),
          `${ESCAPES}%20${seal(token)}%2F${ESCAPES}${seal(token)}%`,
          `depth ${depth}`,
        )
      }
      const mixed = `${token.slice(0, 3)}%5F${token.slice(4)}`
      assert.equal(
        sealed(`%ZZ${mixed}%25${token}%2`),
        `%ZZ${seal(token)}%25${seal(token)}%2`,
        'two depths in one text',
      )
    })
  }
})

test('no credential: a text is never searched or decoded', () => {
  const seal = credentialSlotSeal([], [])
  const searched = (): never => assert.fail('searched for no credential')
  for (const text of ['', 'plain', ESCAPES, `${ESCAPES}%`])
    assert.equal(sealTravellingCredentials(text, [], searched, [], seal), text)
  const base = proofCapsuleOf(0, 1, 1)
  const fact = { ...base.facts[0]!, requestHeaders: {}, requestBody: null, responseBody: ESCAPES }
  const bare = { ...base, facts: [fact] }
  assert.equal(sanitizeKernelInputSnapshot(bare).facts[0]!.responseBody, ESCAPES)
})

describe('a short and a long credential list', () => {
  for (const n of [0, 1, 8, 40, 200, SHORT_LIST, LONG_LIST])
    test(`find the same ${n} credentials in the same order`, () => {
      // Shared heads, one credential inside another, and a repeated entry.
      const listed = tokensOf(n).map((t, i) => (i % 4 === 1 ? shareTokenOf(i - 1).slice(0, 20) : t))
      if (n > 4) listed[4] = listed[0]!
      const spelled = listed.filter((_, i) => i % 3 !== 2)
      const text = `${ESCAPES}${[...spelled].reverse().join('')}${listed.map(c => c.slice(0, 12)).join('%20')}`
      const expected = listed.filter(c => text.includes(c))
      assert.ok(expected.length >= spelled.length)
      assert.deepEqual(spelledCandidatesOf(listed)(text), expected)
      assert.deepEqual(spelledCandidatesOf([...listed, ...FILLER])(text), expected)
      assert.deepEqual(spelledCandidatesOf([...FILLER, ...listed])(text), expected)
    })

  for (const n of [0, 1, 8, 40, 200, SHORT_LIST, LONG_LIST])
    test(`save the same bytes for a body that spells ${n} credentials`, () => {
      const base = proofCapsuleOf(0, 1, 1)
      const exchange = (id: string, responseBody: string): KisFact => ({
        ...{ exchangeId: id, seq: 1, origin: 'https://app-a.example.test', status: 200 },
        ...{ method: 'GET', path: '/notes', actorPersona: 'user_0', actorTenant: 't-0' },
        responseBody,
      })
      const issuing = (tokens: readonly string[], id: string): KisFact[] =>
        tokens.map((share_token, i) => exchange(`${id}${i}`, JSON.stringify({ share_token })))
      const tokens = tokensOf(n)
      const bodyWith = (spell: (token: string, i: number) => string): string =>
        `${ESCAPES}${tokens.map((t, i) => `%20${spell(t, i)}%2F`).join('')}`
      const read = exchange(
        'x0',
        bodyWith((t, i) => encodedOf(t, i % 3)),
      )
      const saved = (extra: readonly KisFact[]): readonly KisFact[] =>
        sanitizeKernelInputSnapshot({
          ...base,
          facts: [read, ...issuing(tokens, 'i'), ...extra],
          claims: { ...base.claims, probe: 'x0' },
        }).facts.slice(0, n + 1)
      const seal = credentialSlotSeal([], tokens)
      const facts = saved([])
      assert.equal(
        facts[0]!.responseBody,
        bodyWith(t => seal(t)),
      )
      const others = Array.from({ length: LONG_LIST }, (_, i) => shareTokenOf(1000 + i))
      assert.equal(JSON.stringify(saved(issuing(others, 'o'))), JSON.stringify(facts))
    })
})
