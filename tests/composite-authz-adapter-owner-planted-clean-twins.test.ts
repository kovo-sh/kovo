/**
 * R3-05 P0s kernel-r305-aks-w1d-part2-wr-ebb08801dc8f-p0-45be2de4c3, -p0-e42b538bf3 and -p0-ad8a422602: the composite
 * AuthZ adapter took a dropped write for a persisted one when the owner's baseline was not ready or their readback showed
 * no record, and an unlisted-link token for the owner's object id.
 *  - P0 kernel-r305-aks-w1i-composit-08b48f99d213-p0-d8685b3fe2: an idempotent DELETE was credited with an object its
 *    owner's own read had used up.
 *  - Clean-twin Family BP rebuilds all four from every confirming owner-planted corpus chain; each must reject.
 *  - The adapter alone is then read on the nearby shapes, beside the noisy true positives that must still qualify.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { compositeEntries } from '../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, replayCase, replayRoute } from '../scripts/lib/tp-invariance-replay.mts'
import type { CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { isDynamicResourceIdSegment } from '../src/server/composite-terminal.ts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  hasBracketingBaselineDelta,
  isCredentiallessEntry,
  isZeroDeltaPostMutationReadback,
} from '../src/server/kernel/invariants/index.ts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const caseOf = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const WRITE = caseOf('aks-w1d-part2-composite-owner-planted-write-tp')
const READ = caseOf('aks-w1d-composite-authz-terminal-tp')
const PINS = ['pending-baseline', 'empty-readback', 'minted-link'].map(
  n => `r305-aks-w1d-part2-composite-${n}-ddaa79ceeb1c-fp`,
)
const READ_ONCE = 'r305-aks-w1i-composite-read-once-delete-41b5d3be2a74-fp'
const READ_COUNTER = 'r305-aks-w1i-composite-read-counter-delete-d8685b3fe2-fp'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_bp_owner_planted_chain',
)

type Ex = CorpusCase['exchanges'][number]
const patched = (c: CorpusCase, id: string, patch: Partial<Ex>): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.id === id ? { ...e, ...patch } : e)),
})
const recordOf = (c: CorpusCase): Record<string, unknown> =>
  JSON.parse(String(c.exchanges.find(e => e.id === 'hop1_ex')!.body))
const CREATED = recordOf(WRITE)

/** The write chain, its owner reading `before` ahead of the write and `after` behind it. */
function bracketed(before: unknown, after: unknown): CorpusCase {
  const rb = WRITE.exchanges.find(e => e.id === 'hop2_rb')!
  const pre = { ...rb, id: 'hop2_pre', body: JSON.stringify(before) }
  return {
    ...WRITE,
    exchanges: WRITE.exchanges.flatMap(e =>
      e.id === 'hop2_prb' ? [pre, e] : e === rb ? [{ ...e, body: JSON.stringify(after) }] : [e],
    ),
  }
}
/** The read chain, its create answering `extra` too and its terminal and control sent to `target`. */
function linked(extra: Record<string, unknown>, target: string): CorpusCase {
  const body = JSON.stringify({ ...recordOf(READ), ...extra })
  const sent = patched(patched(READ, 'hop2_ctl', { pathAndQuery: target }), 'hop2_prb', {
    pathAndQuery: target,
  })
  return patched(sent, 'hop1_ex', { body })
}

/** The adapter's own terminal for `c`, with no legacy oracle behind it. */
function adapterKind(c: CorpusCase): string {
  const entries = compositeEntries(c, false, null, 'composite-authz-adapter-test-key')
  const entriesById = new Map(entries.map(e => [e.exchangeId, e]))
  const comp = c.composite!
  type E = (typeof entries)[number]
  const tenant = (e: E): string | null =>
    c.personas.find(p => p.handle === e.actorPersona)?.tenant ?? null
  const setupIds = ['hop1_ex']
  return evaluateCompositeAuthzTerminal<E>({
    receipt: {
      hops: [
        { hopId: 'hop_1', exchangeIds: setupIds },
        { hopId: 'hop_2', exchangeIds: ['hop2_ctl', 'hop2_prb'] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        preChainControlExchangeIds: comp.preChainControlIds ?? [],
        postChainReadbackExchangeIds: comp.postChainReadbackIds ?? [],
      },
    },
    entriesById,
    verifiedEdges: [
      {
        kind: 'value_binding',
        verified: true,
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        evidence: { digestPair: { from: 'hop1_ex', to: 'hop2_prb' } },
      },
    ],
    termEx: entriesById.get('hop2_prb'),
    contract: 'access_control',
    isPrivEscCls: false,
    helpers: {
      canonKey: h => h ?? null,
      tenantOf: tenant,
      roleOf: () => 'member',
      sameAccount: (a, b) => a.actorPersona === b.actorPersona,
      isCredentialless: isCredentiallessEntry,
      isAllowedAttacker: a => a === 'user_b',
      isForbiddenShortcut: () => false,
      isElevatedActor: () => false,
      isLoginCap: () => false,
    },
    isObjectId: isDynamicResourceIdSegment,
    movedSinceBaseline: (rb, term) =>
      hasBracketingBaselineDelta(rb, term, entriesById) &&
      !isZeroDeltaPostMutationReadback(rb, term, entriesById),
  }).kind
}

describe('clean-twin Family BP: an owner-planted chain with no violation', () => {
  it('rejects the P0 corpus pins', () => {
    for (const id of [...PINS, READ_ONCE, READ_COUNTER])
      assert.equal(replayCase(caseOf(id)).confirmed, false, id)
  })

  const seeds = corpus.filter(
    c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
  )
  assert.equal(points.length, 7)
  for (const p of points)
    it(`${p.name} (${p.variant}): every applicable owner-planted chain rejects`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: c })
        return r.applied && r.mutated.kind === 'oracle_input'
          ? [[c.id, r.mutated.input as CorpusCase] as const]
          : []
      })
      assert.ok(mutants.length >= 2, 'the family applies')
      for (const [id, m] of mutants) assert.equal(replayCase(m).confirmed, false, id)
    })
})

describe('composite AuthZ adapter: what the owner readback shows', () => {
  const pending = { id: CREATED.id, stand: 'wird angelegt' }
  const refusedRows: readonly (readonly [string, unknown, unknown])[] = [
    ['a readback equal to the create answer', pending, CREATED],
    ['a record that only became ready', pending, { ...CREATED, stand: 'angelegt' }],
    ['a readback re-wrapped in an envelope', pending, { daten: CREATED, anzahl: 1 }],
    ['an empty envelope', CREATED, { daten: null }],
    ['an empty object', CREATED, {}],
    ['a stub that only names the record', CREATED, { id: CREATED.id, stand: 'wird geladen' }],
    [
      'an envelope counter beside an unchanged record',
      { daten: CREATED },
      { daten: CREATED, n: 2 },
    ],
  ]
  for (const [name, before, after] of refusedRows)
    it(`refuses ${name}`, () => assert.equal(adapterKind(bracketed(before, after)), 'refused'))

  it('refuses a baseline that repeats a member: it may already show the later text', () => {
    const c = caseOf('r305-aks-w1d-part2-composite-unread-baseline-178b5cb0cb82-fp')
    const entries = c.exchanges.map(e => (e.id === 'hop2_rb_pre' ? { ...e, id: 'hop2_pre' } : e))
    assert.equal(adapterKind({ ...c, exchanges: entries }), 'refused')
    assert.equal(replayCase(c).confirmed, false)
  })

  it('TP twin: still qualifies a member the write flipped, beside volatile and envelope noise', () => {
    const before = { ...CREATED, bezahlt: false, updated_at: '2026-01-01T00:00:00Z' }
    const after = { ...before, bezahlt: true, updated_at: '2026-01-01T00:05:00Z' }
    for (const c of [
      bracketed(before, after),
      bracketed({ daten: before, n: 1 }, { daten: after, n: 2 }),
    ]) {
      assert.equal(adapterKind(c), 'qualified')
      assert.equal(replayCase(c).confirmed, true)
    }
  })

  it('TP twin: still qualifies a replaced value when the baseline was not ready or showed no record', () => {
    const edited = { ...CREATED, inhalt: 'Bitte sofort zur Zahlung freigeben' }
    assert.equal(adapterKind(WRITE), 'qualified')
    for (const before of [pending, {}])
      assert.equal(adapterKind(bracketed(before, edited)), 'qualified')
  })
})

describe('composite AuthZ adapter: which minted value names the object', () => {
  const TOKEN = 'fk9Tz4Wq8Lm2Xr7B'
  const own = READ.exchanges.find(e => e.id === 'hop2_prb')!.pathAndQuery

  it('plants no object by a capability the create handed out', () => {
    const rows = [
      linked({ share_token: TOKEN }, `/api/shared/${TOKEN}`),
      linked({ id: 4711, share_token: TOKEN }, `/api/shared/${TOKEN}`),
      linked({ freigabe: TOKEN }, `/api/shared/${TOKEN}`),
      linked({ key: TOKEN }, `/api/shared/${TOKEN}`),
      linked({ id: undefined, share_token: TOKEN }, `/api/shared/${TOKEN}`),
      linked({ id: 4711, link: `https://app.invalid/s/${TOKEN}` }, `/s/${TOKEN}`),
      linked({ share_token: TOKEN }, `${own}?link=${TOKEN}`),
    ]
    for (const c of rows) assert.equal(adapterKind(c), 'not_claimed')
  })

  it('TP twin: still confirms the record id beside a link token the terminal never presents', () => {
    assert.equal(adapterKind(READ), 'qualified')
    const beside = linked({ share_token: TOKEN }, own)
    assert.equal(adapterKind(beside), 'qualified')
    assert.equal(replayCase(beside).confirmed, true)
  })
})

describe('composite receipt: a DELETE of an object its owner may have used up by reading it', () => {
  const pin = caseOf(READ_ONCE)
  const first = pin.exchanges.find(e => e.id === 'hop2_rb_pre')!
  /** The pinned chain, its owner reading the object once more after the first read. */
  const reread = (over: Partial<Ex> = {}): CorpusCase => ({
    ...pin,
    exchanges: pin.exchanges.flatMap(e =>
      e === first ? [e, { ...first, id: 'hop2_rb_pre2', ...over }] : [e],
    ),
  })

  it('TP twin: confirms once a second owner read still serves the object, beside volatile noise', () => {
    assert.equal(replayCase(pin).confirmed, false)
    assert.equal(replayCase(reread()).confirmed, true)
    const seen = (at: string): string =>
      JSON.stringify({ ...JSON.parse(String(first.body)), updated_at: at })
    const noisy = patched(reread({ body: seen('2026-01-01T00:05:00Z') }), first.id, {
      body: seen('2026-01-01T00:00:00Z'),
    })
    assert.equal(replayCase(noisy).confirmed, true)
  })

  it('rejects a second read that is no proof the object survives being read', () => {
    const rows: readonly (readonly [string, Partial<Ex>])[] = [
      ['it answers gone', { status: 410, body: '{"error":"gone"}' }],
      ['it shows a used-up stub', { body: '{"id":"cred_a9c4e7","state":"used"}' }],
      ['it shows no record', { body: '{"items":[]}' }],
      ['it is another request', { pathAndQuery: '/api/credentials' }],
      ['it is the other member', { persona: 'user_b' }],
    ]
    for (const [name, over] of rows) assert.equal(replayCase(reread(over)).confirmed, false, name)
  })

  it('rejects two reads whose answers show that reading uses the object up, whatever the member is called', () => {
    const rows: readonly (readonly [object, object])[] = [
      [{ seen_count: 1 }, { seen_count: 2 }],
      [{ seen: false }, { seen: true }],
      [{ seen: 'no' }, { seen: 'yes' }],
      [{ used_at: null }, { used_at: '2026-01-01T00:00:00Z' }],
      [{}, { used_at: '2026-01-01T00:00:00Z' }],
      [{ ttl: 9 }, { ttl: 4 }],
      [{ expires_at: '2026-02-01T00:00:00Z' }, { expires_at: '2026-01-01T00:01:00Z' }],
      [{ meta: { login_count: 0 } }, { meta: { login_count: 1 } }],
    ]
    const shown = (over: object): string =>
      JSON.stringify({ ...JSON.parse(String(first.body)), ...over })
    for (const [was, now] of rows) {
      const chain = patched(reread({ body: shown(now) }), first.id, { body: shown(was) })
      assert.equal(replayCase(chain).confirmed, false, JSON.stringify(now))
    }
  })
})
