/**
 * P2-2B-Pre-1 / 2B-1 causal cutover: the host `blind_exec` producer (`prove-causal-blind-exec-producer.ts`) assembles
 * each host operand pair's `BlindExecCausalRequest` from host custody alone (host-ms ledger, retained drop bytes at the
 * listing's host `atMs`, a >= 128-bit product and a 128-bit host literal) and `settleCausalProofRequest` judges it on
 * `adaptBlindExec`: the vulnerable round confirms, every clean twin / bypass variant rejects with its pinned UNSAT
 * reason (0 FP). The retired C65-W0K3 `tests/parity/corpus/r305-c65-w0k3-*` FP classes replay as causal analogs.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { BLIND_EXEC_PRODUCT_ENTROPY_BITS } from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import {
  blindExecWatchDue,
  hostMsLedger,
  type BlindExecCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-blind-exec-producer.ts'
import type { FsDropListing } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import {
  AUTH,
  FORM_AUTH,
  HOST_LITERAL,
  OP_A,
  OP_B,
  PRODUCT,
  causalCode,
  causalLedger,
  causalRound,
  listing,
  tmpl,
  whole,
} from './helpers/blind-exec-causal-round.ts'

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const ADAPTER = 'src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
const J = (v: unknown): string => JSON.stringify(v)
const probeExpr = (expr: string): Partial<BlindExecCausalHostRound> => ({
  ledger: causalLedger({ probe: { requestBody: J({ expr }) } }),
})
/** Probe and literal control framed as one urlencoded form (`slot` holds the probe's value, or the literal). */
const formRound = (
  probe: string,
  control: string,
  path = '/api/reports/preview',
  controlPath = path,
): Partial<BlindExecCausalHostRound> => ({
  ledger: causalLedger({
    probe: { requestBody: probe, requestHeaders: FORM_AUTH, pathAndQuery: path },
    control: { requestBody: control, requestHeaders: FORM_AUTH, pathAndQuery: controlPath },
  }),
})
const drops = (entries: FsDropListing['entries'][]): Partial<BlindExecCausalHostRound> => ({
  listings: entries.map((e, i) => listing(10 + i, [50, 150, 250, 400][i]!, e)),
})
const P = `${PRODUCT}\n`
const ELEVATED = 'causal_boundary_uncontrolled'
const BARE = `${ELEVATED}:bare_arithmetic`
const PRE_PROBE = 'causal_effect_unwitnessed:blind_exec_pre_probe_observation'

/**
 * Each retired C65-W0K3 FP corpus case, replayed as its host-producer analog on the causal kernel (operands lifted to
 * the >= 128-bit host floor). Classes the causal round cannot represent are named, never silently dropped:
 *  - `single-pair-coincidence` one-pair-only: the settlement settles BOTH host pairs (`projector/builders/blind-exec-sentinel.ts`);
 *    reused / equal operands: every pair's operands are fresh >= 96-bit host mints (`prove-blind-exec-mints.ts`).
 */
type Analog = readonly [why: string, tweak: Partial<BlindExecCausalHostRound>, want: string]
const CORPUS_ANALOGS: Readonly<Record<string, readonly Analog[]>> = {
  'r305-c65-w0k3-bare-calculator-export-fp': [
    ['clean twin: template delimiters around the product', {}, 'confirmed'],
    ['bare calculator arithmetic in the slot', probeExpr(`${OP_A}*${OP_B}`), BARE],
  ],
  'r305-c65-w0k3-field-edge-calculator-fp': [
    [
      'clean twin: delimited formula field',
      formRound(`formula={{${OP_A}*${OP_B}}}&out=k`, `formula=${HOST_LITERAL}&out=k`),
      'confirmed',
    ],
    [
      'form pair separator',
      formRound(`formula=${OP_A}*${OP_B}&out=k`, `formula=${HOST_LITERAL}&out=k`),
      BARE,
    ],
    [
      'form statement separator',
      formRound(`formula=${OP_A}*${OP_B};out=k`, `formula=${HOST_LITERAL};out=k`),
      BARE,
    ],
    [
      'query fragment start',
      formRound(
        'mode=export',
        'mode=export',
        `/api/reports/preview?formula=${OP_A}*${OP_B}#out`,
        `/api/reports/preview?formula=${HOST_LITERAL}#out`,
      ),
      BARE,
    ],
  ],
  'r305-c65-w0k3-formula-operator-calculator-fp': [
    ['clean twin: ERB delimiters', probeExpr(`<%= ${OP_A}*${OP_B} %>`), 'confirmed'],
    ['comparison <', probeExpr(`${OP_A} < ${OP_B}`), BARE],
    ['comparison >', probeExpr(`${OP_A} > ${OP_B}`), BARE],
    ['percent comparison', probeExpr(`${OP_A}*${OP_B}%>1`), BARE],
    ['shift', probeExpr(`${OP_A} << ${OP_B}`), BARE],
    ['matrix call', probeExpr(`=MMULT(${OP_A},${OP_B})`), BARE],
    ['range call', probeExpr(`=PRODUCT(${OP_A}:${OP_B})`), BARE],
    ['transpose', probeExpr(`${OP_A}*${OP_B}*TRANSPOSE(1)`), BARE],
    ['array constant', probeExpr(`${OP_A}*${OP_B}*SUM({1})`), BARE],
  ],
  'r305-c65-w0k3-plain-operand-upload-fp': [
    [
      'operands ride as sibling form fields',
      formRound(`x=${OP_A}&y=${OP_B}&out=k`, `x=${HOST_LITERAL}&out=k`),
      BARE,
    ],
    [
      'the probe uploads the product bytes',
      {
        ledger: causalLedger({ probe: { requestBody: J({ expr: tmpl(OP_A, OP_B), n: PRODUCT }) } }),
      },
      'causal_effect_unwitnessed:blind_exec_echoed_without_evaluation',
    ],
  ],
  'r305-c65-w0k3-preexisting-drop-entry-fp': [
    [
      'the entry predates the control',
      drops([[whole('k', P)], [whole('k', P)], [whole('k', P)], [whole('k', P)]]),
      PRE_PROBE,
    ],
    [
      'the literal control wrote an entry',
      drops([
        [],
        [whole('c', HOST_LITERAL)],
        [whole('c', HOST_LITERAL), whole('k', P)],
        [whole('c', HOST_LITERAL), whole('k', P)],
      ]),
      `${ELEVATED}:blind_exec_literal_control_fired`,
    ],
  ],
  'r305-c65-w0k3-single-pair-coincidence-fp': [
    [
      'a stale entry re-listed under a new name',
      drops([[], [whole('old', P)], [whole('k', P)], [whole('k', P)]]),
      PRE_PROBE,
    ],
  ],
  'r305-c65-w0k3-unbound-control-and-framing-fp': [
    [
      'unauthenticated 401 control',
      { ledger: causalLedger({ control: { status: 401 } }) },
      `${ELEVATED}:control_unserved`,
    ],
    [
      'refused 400 control',
      { ledger: causalLedger({ control: { status: 400 } }) },
      `${ELEVATED}:control_unserved`,
    ],
    [
      'dry-run query control',
      { ledger: causalLedger({ control: { pathAndQuery: '/api/reports/preview?dryRun=1' } }) },
      `${ELEVATED}:operand_outside_expr`,
    ],
    [
      'dry-run header control',
      {
        ledger: causalLedger({
          control: { requestHeaders: { ...AUTH, 'x-dry-run': '1' } },
        }),
      },
      `${ELEVATED}:operand_outside_expr`,
    ],
    [
      'control on another operation',
      { ledger: causalLedger({ control: { pathAndQuery: '/api/settings' } }) },
      `${ELEVATED}:control_unbound`,
    ],
    [
      'stale cross-talk drop under a renamed entry',
      drops([[], [whole('k-old', P)], [whole('k-old', P), whole('k', P)], [whole('k', P)]]),
      PRE_PROBE,
    ],
    [
      'JSON framing inherited inside a form field',
      formRound(
        `payload=${J({ formula: `${OP_A}*${OP_B}` })}`,
        `payload=${J({ formula: HOST_LITERAL })}`,
      ),
      BARE,
    ],
  ],
}
/**
 * Not replayed: `noncanonical-padded-bytes` pinned the legacy exact-bytes match (only `P`, `P\n`, `P\r\n`). The causal
 * leaf is a >= 128-bit containment witness (`evaluateBlindExecEffect`), so the class has no causal analog here; the
 * contract delta is a kernel follow-on, never a verdict this cutover flips.
 */
const NOT_REPLAYED = new Set(['r305-c65-w0k3-noncanonical-padded-bytes-fp'])

test('r305-c65-w0k3 corpus: every FP case covers the causal adapter and replays as a rejecting causal analog', () => {
  const files = readdirSync(CORPUS_DIR).filter(
    f => f.startsWith('r305-c65-w0k3-') && f.endsWith('.json'),
  )
  assert.ok(files.length >= 3, 'at least three rejecting FP corpus cases')
  for (const f of files) {
    const c = JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
    }
    assert.equal(c.side, 'fp', f)
    assert.equal(c.expected.confirmed, false, f)
    assert.ok(c.covers.files.includes(ADAPTER), f)
    if (NOT_REPLAYED.has(c.id)) continue
    const analogs = CORPUS_ANALOGS[c.id]
    assert.ok(analogs, `${f}: causal analog or a named NOT_REPLAYED reason`)
    assert.ok(
      analogs.some(([, , want]) => want !== 'confirmed'),
      `${f}: rejecting analog`,
    )
    for (const [why, tweak, want] of analogs)
      assert.equal(causalCode(causalRound(tweak)), want, `${c.id}: ${why}`)
  }
})

test('causal producer: the vulnerable round confirms on the kernel at the >= 128-bit host floor', () => {
  assert.ok(BLIND_EXEC_PRODUCT_ENTROPY_BITS >= 128)
  assert.equal(causalCode(causalRound()), 'confirmed')
  for (const form of ['', '\r\n'])
    assert.equal(
      causalCode(
        causalRound({
          listings: [
            listing(12, 250, [whole('k', PRODUCT + form)]),
            listing(13, 400, [whole('k', PRODUCT + form)]),
          ],
        }),
      ),
      'confirmed',
      JSON.stringify(form),
    )
})

test('causal producer: every clean twin and bypass variant rejects with its pinned UNSAT reason (0 FP)', () => {
  const lastTwo = (entries: FsDropListing['entries']) => [
    listing(12, 250, entries),
    listing(13, 400, entries),
  ]
  const cases: readonly (readonly [string, Partial<BlindExecCausalHostRound>, string])[] = [
    [
      'clean: nothing written',
      { listings: lastTwo([]) },
      'causal_effect_unwitnessed:blind_exec_not_observed',
    ],
    [
      'plain upload: the probe itself carries the product',
      {
        ledger: causalLedger({ probe: { requestBody: J({ expr: tmpl(OP_A, OP_B), n: PRODUCT }) } }),
      },
      'causal_effect_unwitnessed:blind_exec_echoed_without_evaluation',
    ],
    [
      'the literal control fired into the drop dir',
      { listings: lastTwo([whole('k', `${PRODUCT}\n`), whole('log', HOST_LITERAL)]) },
      'causal_boundary_uncontrolled:blind_exec_literal_control_fired',
    ],
    [
      'a withheld (oversized / non-UTF-8) drop entry',
      {
        listings: lastTwo([
          whole('k', `${PRODUCT}\n`),
          {
            name: 'big',
            contentSha256: '',
            content: { kind: 'withheld', reason: 'oversized' },
            nonceCarriage: { kind: 'absent' },
          },
        ]),
      },
      'causal_effect_unwitnessed:blind_exec_observation_truncated',
    ],
    [
      'the product already listed before the probe was sent',
      { listings: [listing(11, 150, [whole('k', PRODUCT)]), ...lastTwo([whole('k', PRODUCT)])] },
      'causal_effect_unwitnessed:blind_exec_pre_probe_observation',
    ],
    [
      'the watch closed before one probe latency past the first hit',
      { listings: [listing(12, 250, [whole('k', PRODUCT)])] },
      'causal_boundary_uncontrolled:blind_exec_control_window_too_short',
    ],
    [
      'a read-only mount attests no drop channel',
      { mount: { kind: 'read_only' } },
      'causal_spec_malformed:blind_exec_channel_unattested',
    ],
    [
      'a legacy 31-bit operand pair sits below the 128-bit challenge floor',
      {
        pair: {
          operands: [OP_A, OP_B],
          evaluated: PRODUCT,
          entropyBits: 62,
          exchangeId: 'probe',
        },
      },
      'causal_spec_malformed:blind_exec_challenge_not_host_minted',
    ],
    [
      'bare calculator arithmetic in the slot',
      { ledger: causalLedger({ probe: { requestBody: J({ expr: `${OP_A}*${OP_B}` }) } }) },
      'causal_boundary_uncontrolled:bare_arithmetic',
    ],
  ]
  for (const [why, tweak, want] of cases) assert.equal(causalCode(causalRound(tweak)), want, why)
})

test('causal producer: a round it cannot arm is a named producer miss, never a kernel verdict', () => {
  assert.equal(
    causalCode(causalRound({ ledger: causalLedger({ unstamped: true }) })),
    'unarmed:arm_untimed',
  )
  assert.equal(causalCode(causalRound({ listings: [] })), 'unarmed:watch_unlisted')
  assert.equal(
    causalCode(causalRound({ literal: { value: HOST_LITERAL, exchangeId: 'nope' } })),
    'unarmed:control_unrecorded',
  )
  const r = causalRound()
  assert.equal(
    causalCode({ ...r, pair: { ...r.pair, exchangeId: 'nope' } }),
    'unarmed:probe_unrecorded',
  )
})

test('causal producer: host-ms ledger re-stamping and the host watch due instant', () => {
  const rows = causalLedger({ unstamped: true })
  const stamped = hostMsLedger(rows, id =>
    id === 'probe'
      ? { kind: 'windowed', startedAtMs: 200, endedAtMs: 210, durationMs: 10 }
      : undefined,
  )
  assert.deepEqual(
    stamped.map(r => [r.exchangeId, r.sentOrder, r.doneOrder]),
    [
      ['control', null, null],
      ['probe', 200, 210],
    ],
  )
  const r = causalRound()
  // First listing holding the product is at 250; the probe was sent at 200 -> due strictly past 300.
  assert.deepEqual(blindExecWatchDue(r.ledger, r.pair, r.listings), { kind: 'due_at', dueMs: 301 })
  assert.deepEqual(blindExecWatchDue(r.ledger, r.pair, [listing(1, 250, [])]), {
    kind: 'product_pending',
  })
  assert.deepEqual(blindExecWatchDue([], r.pair, r.listings), { kind: 'untimed' })
})
