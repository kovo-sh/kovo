// @kernel @fixes kernel-r305-fix-causal-authz-f2f5c18cfee9-p0-7f27340142
/**
 * R3-05 closed loop: an id the application issued to the actor stays the actor's when the page spells it with character
 * references after a leaf that already listed the same raw spelling, so an owner create that names it as a viewer is an
 * inline grant on the read and the write stage (mutator family `r305_cg_listed_spelling_inline_grant`). The same create
 * naming an unrelated id still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CG_CREATE_ID,
  R305_CG_ISSUED_ID,
} from '../scripts/lib/clean-twin-mutators-r305-cg-listed-spelling-inline-grant-aa085a96df4f.mts'
import { isRec, type FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import {
  ACTOR,
  assertConfirmed,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  PEER,
  reasonOf,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

const UNRELATED_ID = '6e0b9d2c-5f3a-4d1e-8c7b-4a9f2e6d1c5b'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cg_listed_spelling_inline_grant',
)

/** The mutant with its owner create naming an unrelated viewer: the page stays, the grant is gone. */
function ungranted(s: FuzzSubject): FuzzSubject {
  assert.ok(s.kind === 'kis' && isRec(s.snapshot) && isRec(s.snapshot.causal))
  const { causal } = s.snapshot
  assert.ok(Array.isArray(causal.ledger))
  const ledger = causal.ledger.filter(isRec).map(x => {
    if (x.exchangeId !== R305_CG_CREATE_ID) return x
    const body = String(x.requestBody)
    assert.ok(body.includes(R305_CG_ISSUED_ID))
    return { ...x, requestBody: body.replace(R305_CG_ISSUED_ID, UNRELATED_ID) }
  })
  return { kind: 'kis', snapshot: { ...s.snapshot, causal: { ...causal, ledger } } }
}

test('FP: every inline grant to an id the page spells twice rejects; TP twin: an unrelated viewer confirms', () => {
  assert.equal(points.length, 4)
  for (const { seed, subject } of dbFrameSeeds()) {
    assert.equal(evaluateEither(subject, DB_FRAME_EVALUATORS).confirmed, true, seed)
    for (const p of points) {
      const at = `${seed} ${p.variant}`
      const r = p.mutate(subject)
      assert.ok(r.applied, at)
      assert.equal(evaluateEither(r.mutated, DB_FRAME_EVALUATORS).confirmed, false, at)
      assert.equal(evaluateEither(ungranted(r.mutated), DB_FRAME_EVALUATORS).confirmed, true, at)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  }
})

const PIN_ID = 'r305-wire-planes-listed-spelling-inline-grant-aa085a96df4f-fp'
const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${PIN_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly exchanges: readonly {
    readonly id: string
    readonly requestBody?: string
    readonly body: string
  }[]
  readonly dbRowInlineGrantPin: {
    readonly page: string
    readonly create: string
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
  }
}

test('rejecting pin: the owner create naming the issued id vetoes as the owner’s wire write', () => {
  const { page, create, expected } = pin.dbRowInlineGrantPin
  const [pageHop, createHop] = [page, create].map(id => pin.exchanges.find(e => e.id === id))
  assert.ok(pageHop && createHop?.requestBody)
  const shown: Raw = {
    ...wire(ACTOR, 'GET', '/profile', 200),
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: pageHop.body,
  }
  const round = (mode: 'read' | 'write', requestBody: string): BracketScenario => ({
    mode,
    frontier: FRONTIER,
    prior: [shown],
    timeline: p => [
      ex('create', wire(OWNER, 'POST', '/api/records', 201, undefined, JSON.parse(requestBody))),
      snap(mode === 'read' ? 'sPre' : 's0'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      ...(mode === 'read' ? [] : [snap('s1')]),
      ex('probe', p),
      ...(mode === 'read' ? [snap('sPost')] : [snap('s2'), snap('s3')]),
    ],
  })
  const granted = createHop.requestBody
  assert.ok(granted.includes(R305_CG_ISSUED_ID))
  for (const mode of ['read', 'write'] as const) {
    const r = settle(round(mode, granted))
    assert.equal(r.confirmed, expected.confirmed, mode)
    assert.equal(reasonOf(r), expected.reason, mode)
    assertConfirmed(round(mode, granted.replace(R305_CG_ISSUED_ID, UNRELATED_ID)))
  }
})
