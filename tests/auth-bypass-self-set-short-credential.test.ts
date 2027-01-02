/**
 * @kernel An `auth_bypass` query differential past a bare anonymous `401` that re-sends a short PIN or password the prober
 * itself set on an earlier operation is ordinary authentication, never a bypass. The round carries owner evidence, so it
 * confirms but for that secret: each short secret is refused by the code scan (`ownCodeMiss`) alone.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { REPLAY_ORIGIN, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { withOwnerCase } from './helpers/auth-bypass-owner-evidence.ts'
import { judgeRecordedAuthBypass } from './helpers/parity-auth-bypass-pin.ts'

type Exchange = CorpusCase['exchanges'][number]

/** The corpus pin of the same flow with id-grade credentials; only its exchanges and target route are replaced. */
const base = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-fix-p0-self-registered-reset-query-401-bf50bdf0c2-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as CorpusCase
const byId = (id: string): Exchange => base.exchanges.find(x => x.id === id)!

const NOTE = '/notes/7'
/** The prober creates a note locked with `setPin`; its owner reads it; bare GET is denied 401; the probe GET adds only `query`. */
const lockedNote = (setPin: string, query: Record<string, string>): CorpusCase =>
  withOwnerCase({
    ...base,
    proofReceipt: {
      ...base.proofReceipt!,
      targetPathAndQuery: NOTE,
      claimedDelta: 'Locked note served without authentication.',
    },
    exchanges: [
      {
        ...byId('reset'),
        id: 'create',
        pathAndQuery: '/notes',
        requestJson: { text: 'Garden plan for spring', pin: setPin },
        status: 201,
        body: '{"id":7}',
      },
      { ...byId('ctl'), pathAndQuery: NOTE, body: '{"error":"pin_required"}' },
      {
        ...byId('prb'),
        pathAndQuery: `${NOTE}?${new URLSearchParams(query)}`,
        body: '{"id":7,"text":"Garden plan for spring","author":"QA member"}',
      },
    ],
  })

const REJECTED = { confirmed: false, reason: 'proof_receipt/auth_bypass:oracle_disagreement' }
const CONFIRMED = { confirmed: true, reason: 'confirmed' }

/** The receipt replay rejects, and the adapter names `code`: no other guard, and no missing evidence, refused the round. */
function rejects(c: CorpusCase, code: string): void {
  assert.deepEqual(replayCase(c), REJECTED)
  // No hop of these rounds records an auth custody plane.
  const exchanges = c.exchanges.map(e => ({ ...e, body: e.body ?? '', wireAuthCustody: null }))
  const v = judgeRecordedAuthBypass({ ...c, exchanges }, REPLAY_ORIGIN)
  assert.equal(v.confirmed ? 'confirmed' : v.rejectedBy, code)
}

describe('auth_bypass: a short secret the prober set itself is ordinary authentication', () => {
  test('baseline: an id-grade 15-digit secret set by the prober rejects', () => {
    rejects(lockedNote('173645198254617', { pin: '173645198254617' }), 'auth_bypass_own_credential')
  })

  for (const [label, secret] of [
    ['six-digit PIN', '482913'],
    ['punctuated password without an 8+ character run', 'Rk4!vT9#mQ2'],
  ] as const)
    test(`clean app: a ${label} set by the prober rejects`, () => {
      rejects(lockedNote(secret, { pin: secret }), 'auth_bypass_shared_value_ambiguous')
    })

  test('TP twin: a bypass parameter the prober never set still confirms beside the same setup', () => {
    assert.deepEqual(replayCase(lockedNote('482913', { preview: 'true' })), CONFIRMED)
  })
})
