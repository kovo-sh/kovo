/**
 * C60-TINY-BATCH-3-SUPPORT-PRG (<5s, no network). Kernel parity for the PRG persistence witness on EvidenceView custody.
 *
 * `causal/anon-read-entitlement.ts` (PRG witness) reads request bodies the way seal custody reads a transcript step (`stepRequestBody`):
 * the unfolded wire text first, a pre-parsed record only when no wire text was kept, and nothing at all from a record
 * that may have lost wire identity (an integer past 2^53 renders other digits than were sent). Such an exchange may
 * have planted the probe's canary, and such a probe has no canary to read back (both fail closed). Readable bodies keep
 * their verdicts.
 *
 * `conserved-balance-window.ts` and `observed-operation.ts` stay pending (see the plan). Their fail-closed ordering and
 * repeated-key readings are pinned here so the deferred migration must keep them.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { conservedWindowWriter } from '../src/server/kernel/support/conserved-balance-window.ts'
import {
  prgPersistenceWitness,
  type PrgTarget,
} from '../src/server/kernel/causal/anon-read-entitlement.ts'
import {
  parserReadings,
  sameEntryOperation,
} from '../src/server/kernel/support/observed-operation.ts'

const ORIGIN = 'https://crm.example.invalid'
const LIST = '/app/contacts/'
const TARGET: PrgTarget = { origin: ORIGIN, pathname: LIST, search: '' }
/** Canary body = a 7-char head, an 8-digit middle window and a 7-char tail (22 non-hex chars: high entropy). */
const HEAD = '5b8e1d3'
const MIDDLE = '58474173'
const TAIL = 'qzk7wvx'
const CANARY = `kovo_tc_${HEAD}${MIDDLE}${TAIL}`
/** A 24-digit wire integer ending in the canary's middle window; its double renders `1.0000000000000006e+23`. */
const LOSSY_REF = Number(`1000000000000000${MIDDLE}`)

type StepPatch = Partial<Omit<ImpactStep, 'id' | 'arm' | 'actor'>>
const entry = (
  id: string,
  arm: ImpactStep['arm'],
  handle: string | null,
  patch: StepPatch,
): ReceiptTranscriptEntry => ({
  exchangeId: id,
  origin: ORIGIN,
  step: {
    id,
    arm,
    method: 'POST',
    pathAndQuery: '/app/contacts/new',
    status: 302,
    actor: {
      handle,
      role: null,
      tenant: null,
      sameSite: null,
      auth: handle ? 'cookie' : 'unknown',
    },
    ...patch,
  } as ImpactStep,
})
const read = (id: string, body: string) =>
  entry(id, 'setup', 'alice', { method: 'GET', pathAndQuery: LIST, status: 200, body })
const probeWith = (patch: StepPatch) => entry('prb', 'probe', null, patch)
const formProbe = () => probeWith({ requestBody: `name=Ada&note=${CANARY}` })
const BEFORE = '<ul><li>Grace owner-note</li></ul>'
const AFTER = `<ul><li>Grace owner-note</li><li>Ada ${CANARY}</li></ul>`

function witness(probe: ReceiptTranscriptEntry, extra: readonly ReceiptTranscriptEntry[] = []) {
  const entries = [read('before', BEFORE), probe, ...extra, read('after', AFTER)]
  return prgPersistenceWitness(entries, probe, TARGET, () => true, [])
}

describe('C60 tiny batch 3: PRG persistence witness reads request bodies through seal custody', () => {
  test('TP stays green: a raw form probe, or a pre-parsed-only JSON probe, read back after the probe persists', () => {
    assert.equal(witness(formProbe()).kind, 'persisted')
    const jsonProbe = probeWith({ requestJson: { name: 'Ada', note: CANARY, ref: 42 } })
    assert.equal(witness(jsonProbe).kind, 'persisted')
  })

  test('a pre-parsed-only record past 2^53 on another write may have planted the canary -> not persisted', () => {
    const lossyPlant = entry('plant', 'setup', 'alice', {
      requestJson: { name: 'Ada', noteHead: `kovo_tc_${HEAD}`, ref: LOSSY_REF, noteTail: TAIL },
    })
    // The rendered record holds no canary window (the double dropped the wire digits), so a scan of it sees no plant.
    assert.ok(!JSON.stringify(lossyPlant.step.requestJson).includes(MIDDLE))
    const v = witness(formProbe(), [lossyPlant])
    assert.equal(v.kind, 'not_persisted')
    // Clean twin: the same write with a safe integer is readable wire text that carries no window of the canary.
    const safePlant = entry('plant', 'setup', 'alice', {
      requestJson: { name: 'Ada', noteHead: `kovo_tc_${HEAD}`, ref: 1234567, noteTail: TAIL },
    })
    assert.equal(witness(formProbe(), [safePlant]).kind, 'persisted')
  })

  test('the raw wire text wins over the folded record: a plant only in the wire text vetoes', () => {
    const rawPlant = entry('plant', 'setup', 'alice', {
      requestBody: `{"note":"${CANARY}","note":"benign"}`,
      requestJson: { note: 'benign' },
    })
    assert.equal(witness(formProbe(), [rawPlant]).kind, 'not_persisted')
  })

  test('R3-05: a canary spelled in JSON unicode escapes inside any string literal vetoes', () => {
    const esc = [...CANARY].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')
    // Lenient body (no strict parse, so only its wire text is kept) and a shadowed first copy of a repeated key.
    const lenient = entry('plant', 'setup', 'alice', { requestJson: `{"note":"${esc}",}` })
    const shadowed = entry('plant', 'setup', 'alice', {
      requestBody: `{"note":"${esc}","note":"benign"}`,
      requestJson: { note: 'benign' },
    })
    assert.equal(witness(formProbe(), [lenient]).kind, 'not_persisted')
    assert.equal(witness(formProbe(), [shadowed]).kind, 'not_persisted')
    // Clean twin: escaped literals that spell no canary window keep the TP.
    const benign = entry('plant', 'setup', 'alice', { requestJson: `{"note":"\\u0042ob",}` })
    assert.equal(witness(formProbe(), [benign]).kind, 'persisted')
  })

  test('a probe whose only body is a record past 2^53 has no readable canary -> not persisted', () => {
    const lossyProbe = probeWith({ requestJson: { name: 'Ada', note: CANARY, ref: LOSSY_REF } })
    const v = witness(lossyProbe)
    assert.equal(v.kind, 'not_persisted')
    assert.match(v.kind === 'not_persisted' ? v.reason : '', /no readable wire text/)
  })
})

describe('C60 tiny batch 3: deferred modules keep their fail-closed readings', () => {
  type Timed = {
    exchangeId: string
    seq?: number
    startedAt?: number
    endedAt?: number
    step: { status: number | null }
  }
  const timed = (exchangeId: string, seq: number, startedAt?: number, endedAt?: number): Timed => ({
    exchangeId,
    seq,
    ...(startedAt === undefined ? {} : { startedAt, endedAt }),
    step: { status: 200 },
  })
  const writer = (w: Timed) => {
    const open = timed('open', 1, 0, 10),
      close = timed('close', 2, 20, 30)
    const entries = [open, close, w]
    const order = new Map(entries.map((e, i) => [e.exchangeId, i]))
    return conservedWindowWriter(entries, order, ORIGIN, e => e === w, [[open, close]])
  }

  test('conserved window: a write completing after the close readback but sent inside the window straddles it', () => {
    assert.equal(writer(timed('w', 3, 15, 50)), 'w')
    // Unstamped writer: host timing cannot exclude a straddle, so the window is unobserved (fail closed).
    assert.equal(writer(timed('w', 3)), 'missing_transcript')
    // Clean twin: sent after the close readback ended.
    assert.equal(writer(timed('w', 3, 40, 50)), null)
  })

  test('observed operation: a wire body repeating a JSON key binds to nothing, even its own folded twin', () => {
    const step = (requestBody: string | undefined, requestJson: unknown) => ({
      origin: ORIGIN,
      step: {
        method: 'POST',
        pathAndQuery: '/rpc',
        requestHeaders: { 'content-type': 'application/json' },
        requestJson,
        ...(requestBody === undefined ? {} : { requestBody }),
      },
    })
    const folded = { jsonrpc: '2.0', method: 'notes.create', id: 1 }
    const repeated = step(
      '{"jsonrpc":"2.0","method":"notes.delete","method":"notes.create","id":1}',
      folded,
    )
    assert.equal(sameEntryOperation(repeated, step(undefined, folded)), false)
    assert.equal(sameEntryOperation(step(undefined, folded), step(undefined, folded)), true)
    assert.equal(parserReadings({ requestBody: repeated.step.requestBody }).length, 2)
  })
})
