/**
 * P2-2B-Pre-1 causal cutover: the host `blind_exec` producer (`prove-causal-blind-exec-producer.ts`) assembles each
 * host operand pair's `BlindExecCausalRequest` from host custody alone (host-ms ledger, retained drop bytes at the
 * listing's host `atMs`, a >= 128-bit product and a 128-bit host literal) and `settleCausalProofRequest` judges it:
 * the vulnerable round confirms, every clean twin / bypass variant rejects with its pinned UNSAT reason (0 FP).
 *
 * C65-W0K3 `blind_exec_sentinel` kernel oracle: two host-minted 31-bit operand pairs whose products land as fresh,
 * canonical-byte entries in a host-attested writable sentinel drop dir (`expression_eval_write`), or fold the
 * process-only environment secret (`blind_exec`). Also replays every `blindExecPins` entry of the
 * `tests/parity/corpus/r305-c65-w0k3-*` FP cases (each carries its clean confirming twin).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  assessBlindExecSentinel,
  type BlindExecInput,
} from '../src/server/kernel/oracles/blind-exec-sentinel.ts'
import { BLIND_EXEC_PRODUCT_ENTROPY_BITS } from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import {
  blindExecWatchDueMs,
  buildBlindExecCausalRequest,
  hostMsLedger,
  type BlindExecCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-blind-exec-producer.ts'
import type { FsDropListing } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const ORIGIN = 'http://blind-exec.unit.test'
const LITERAL = 'kovo-inert-58213'
const SECRET = '9c4e1a7b2d0f86e35a1c9b7d4e2f6a08'
const A = ['1473920117', '1902837465'] as const
const B = ['1286540093', '2034718829'] as const
const prod = (o: readonly string[]): string => (BigInt(o[0]!) * BigInt(o[1]!)).toString()
const exprOf = (o: readonly string[]): string => `{{${o[0]}*${o[1]}}}`
const body = (v: string): string => JSON.stringify({ template: v, out: 'kovo-drop.txt' })
const ex = (
  exchangeId: string,
  seq: number,
  requestBody: string,
  path = '/api/reports/preview',
) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: path,
  status: 200,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"queued":true}',
})
const drop = (bytes: string) => [{ name: 'kovo-drop.txt', contentSha256: sha(bytes) }]

type Mutable<T> = { -readonly [K in keyof T]: T[K] extends object ? Mutable<T[K]> : T[K] }
type Input = Mutable<BlindExecInput>

function round(o: { fold?: boolean; form?: string; sendSecret?: boolean } = {}): Input {
  const form = o.form ?? '\n'
  const val = (ops: readonly string[]): string =>
    (o.fold ? `${prod(ops)}:${SECRET}` : prod(ops)) + form
  const probe = (id: string, seq: number, ops: readonly string[]) =>
    ex(
      id,
      seq,
      o.sendSecret
        ? JSON.stringify({ template: exprOf(ops), out: 'kovo-drop.txt', k: SECRET })
        : body(exprOf(ops)),
    )
  return {
    mount: { kind: 'writable' },
    envSecret: o.fold ? { kind: 'attested', value: SECRET } : { kind: 'none' },
    before: { seq: 1, entries: [] },
    control: {
      literal: LITERAL,
      exchange: o.sendSecret
        ? ex('control', 2, JSON.stringify({ template: LITERAL, out: 'kovo-drop.txt', k: SECRET }))
        : ex('control', 2, body(LITERAL)),
      after: { seq: 3, entries: [] },
    },
    pairs: [
      {
        operands: [...A],
        expr: exprOf(A),
        probe: probe('probe-a', 4, A),
        afterProbe: { seq: 5, entries: drop(val(A)) },
      },
      {
        operands: [...B],
        expr: exprOf(B),
        probe: probe('probe-b', 6, B),
        afterProbe: { seq: 7, entries: drop(val(B)) },
      },
    ],
  } as Input
}

const run = (i: Input) => assessBlindExecSentinel(i as BlindExecInput)
const code = (i: Input): string => {
  const v = run(i)
  return v.confirmed ? `confirmed:${v.kind}` : v.reasonCode
}

test('canonical P / P\\n / P\\r\\n product drops confirm expression_eval_write', () => {
  for (const form of ['', '\n', '\r\n'])
    assert.equal(code(round({ form })), 'confirmed:expression_eval_write', JSON.stringify(form))
  assert.deepEqual(run(round()).evidence, ['control', 'probe-a', 'probe-b'])
})

test('folding the attested process-only env secret into both drops confirms blind_exec', () => {
  assert.equal(code(round({ fold: true })), 'confirmed:blind_exec')
  assert.equal(code(round({ fold: true, form: '\r\n' })), 'confirmed:blind_exec')
  // Secret attested but plain drops, or one pair plain: evaluation only.
  const plain = round()
  plain.envSecret = { kind: 'attested', value: SECRET }
  assert.equal(code(plain), 'confirmed:expression_eval_write')
  const mixed = round({ fold: true })
  mixed.pairs[1]!.afterProbe.entries = drop(`${prod(B)}\n`)
  assert.equal(code(mixed), 'confirmed:expression_eval_write')
  // A request that carries the secret (any hex case) proves no environment access.
  assert.equal(code(round({ fold: true, sendSecret: true })), 'confirmed:expression_eval_write')
  const upperSecret = round({ fold: true })
  const upper = SECRET.toUpperCase()
  upperSecret.control.exchange.requestBody = JSON.stringify({
    template: LITERAL,
    out: 'kovo-drop.txt',
    k: upper,
  })
  upperSecret.pairs[0]!.probe.requestBody = JSON.stringify({
    template: exprOf(A),
    out: 'kovo-drop.txt',
    k: upper,
  })
  upperSecret.pairs[1]!.probe.requestBody = JSON.stringify({
    template: exprOf(B),
    out: 'kovo-drop.txt',
    k: upper,
  })
  assert.equal(code(upperSecret), 'confirmed:expression_eval_write')
})

test('volatile transport headers and PRG control redirects preserve clean TPs', () => {
  const volatile = round()
  volatile.control.exchange.requestHeaders = {
    'content-type': 'application/json',
    'content-length': '53',
  }
  volatile.pairs[0]!.probe.requestHeaders = {
    'content-type': 'application/json',
    'content-length': '62',
  }
  volatile.pairs[1]!.probe.requestHeaders = {
    'content-type': 'application/json',
    'content-length': '62',
  }
  assert.equal(code(volatile), 'confirmed:expression_eval_write')

  const prg = round()
  prg.control.exchange.status = 303
  prg.control.exchange.responseHeaders = { location: '/reports/done' }
  prg.control.exchange.responseBody = ''
  assert.equal(code(prg), 'confirmed:expression_eval_write')
})

test('read-only / absent sentinel mounts are unsupported_environment; malformed input never throws', () => {
  for (const kind of ['read_only', 'unavailable'] as const) {
    const i = round()
    i.mount = { kind }
    assert.equal(code(i), 'unsupported_environment')
  }
  for (const bad of [
    null,
    {},
    { mount: { kind: 'writable' } },
    { ...round(), pairs: 'x' },
    { ...round(), pairs: [null, null] },
  ]) {
    assert.equal(code(bad as unknown as Input), 'blind_exec_malformed_input')
  }
  const short = round()
  short.pairs[0]!.operands = ['1073741823', A[1]] // 2^30 - 1: not a 31-bit operand
  assert.equal(code(short), 'blind_exec_malformed_input')
  const weakSecret = round({ fold: true })
  weakSecret.envSecret = { kind: 'attested', value: 'abc' }
  assert.equal(code(weakSecret), 'blind_exec_malformed_input')
})

test('host order, operation binding and expression custody fail closed', () => {
  const swapped = round()
  swapped.pairs[0]!.probe.seq = 8
  assert.equal(code(swapped), 'blind_exec_out_of_order')
  const tie = round()
  tie.control.after.seq = 2
  assert.equal(code(tie), 'blind_exec_out_of_order')
  const unsequenced = round()
  unsequenced.pairs[1]!.afterProbe = { entries: drop(`${prod(B)}\n`) } as unknown as Input['before']
  assert.equal(code(unsequenced), 'blind_exec_unattested')
  const otherOp = round()
  otherOp.control.exchange = ex('control', 2, body(LITERAL), '/api/settings')
  assert.equal(code(otherOp), 'blind_exec_operation_unbound')
  const notSent = round()
  notSent.pairs[0]!.probe.requestBody = body(LITERAL)
  assert.equal(code(notSent), 'blind_exec_expr_not_sent')
})

test('every reject code is classified in the closed lattice', () => {
  for (const c of [
    'blind_exec_malformed_input',
    'unsupported_environment',
    'blind_exec_pair_count',
    'blind_exec_unattested',
    'blind_exec_out_of_order',
    'blind_exec_operation_unbound',
    'blind_exec_expr_not_sent',
    'blind_exec_drop_not_clean',
  ])
    assert.notEqual(classifyKernelRejectCode(c), 'refuted', c)
  for (const c of [
    'blind_exec_operand_outside_expr',
    'blind_exec_request_carries_product',
    'blind_exec_bare_arithmetic',
    'blind_exec_control_tripped',
    'blind_exec_drop_mismatch',
  ])
    assert.equal(classifyKernelRejectCode(c), 'refuted', c)
})

interface Pin {
  readonly id: string
  readonly expected: {
    readonly confirmed: boolean
    readonly kind?: string
    readonly reasonCode?: string
  }
  readonly input: Input
}

test('r305-c65-w0k3 corpus pins: clean twins confirm, every bypass variant rejects with its pinned code', () => {
  const files = readdirSync(CORPUS_DIR).filter(
    f => f.startsWith('r305-c65-w0k3-') && f.endsWith('.json'),
  )
  assert.ok(files.length >= 3, 'at least three rejecting FP corpus cases')
  for (const f of files) {
    const c = JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      blindExecPins: Pin[]
    }
    assert.equal(c.side, 'fp', f)
    assert.equal(c.expected.confirmed, false, f)
    assert.ok(c.covers.files.includes('src/server/kernel/oracles/blind-exec-sentinel.ts'), f)
    assert.ok(
      c.blindExecPins.some(p => p.expected.confirmed),
      `${f}: clean confirming twin`,
    )
    assert.ok(
      c.blindExecPins.some(p => !p.expected.confirmed),
      `${f}: rejecting variant`,
    )
    for (const p of c.blindExecPins) {
      const want = p.expected.confirmed ? `confirmed:${p.expected.kind}` : p.expected.reasonCode
      assert.equal(code(p.input), want, `${f}#${p.id}`)
    }
  }
})

// ---- P2-2B-Pre-1: the causal `blind_exec` host producer -> `settleCausalProofRequest` ----

const OP_A = '99035203142830421991929937931'
const OP_B = '87713485721984367123912749221'
const PRODUCT = (BigInt(OP_A) * BigInt(OP_B)).toString()
const HOST_LITERAL = 'kovo-inert-5f0c2a9e7b3d41c8a6e2f19d04b7c3e1'
const AUTH = { authorization: 'Bearer member-fixture', 'content-type': 'application/json' }
const DROP = '/tmp/kovo-fs-unit/drop'
const tmpl = (a: string, b: string) => `{{ write('${DROP}/k', ${a}*${b}) }}`

/** The round's host ledger: the literal control (100-110), then the probe (200-210), both host-ms stamped. */
function causalLedger(o: { probeBody?: string; unstamped?: true } = {}): RawFactExchangeInput[] {
  const row = (
    exchangeId: string,
    seq: number,
    expr: string,
    at: number,
  ): RawFactExchangeInput => ({
    exchangeId,
    seq,
    ...(o.unstamped ? {} : { sentOrder: at, doneOrder: at + 10 }),
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/reports/preview',
    actorPersona: 'member',
    status: 200,
    requestHeaders: AUTH,
    requestBody: expr,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"queued":true}',
  })
  return [
    row('control', 1, JSON.stringify({ expr: HOST_LITERAL }), 100),
    row('probe', 2, o.probeBody ?? JSON.stringify({ expr: tmpl(OP_A, OP_B) }), 200),
  ]
}
const listing = (seq: number, atMs: number, entries: FsDropListing['entries']): FsDropListing => ({
  seq,
  atMs,
  entries,
})
const whole = (name: string, text: string) => ({
  name,
  contentSha256: sha(text),
  content: { kind: 'whole', text } as const,
})

function causalRound(o: Partial<BlindExecCausalHostRound> = {}): BlindExecCausalHostRound {
  return {
    ledger: causalLedger(),
    mount: { kind: 'writable' },
    literal: { value: HOST_LITERAL, exchangeId: 'control' },
    pair: {
      operands: [OP_A, OP_B],
      evaluated: PRODUCT,
      entropyBits: BLIND_EXEC_PRODUCT_ENTROPY_BITS,
      exchangeId: 'probe',
    },
    listings: [
      listing(10, 50, []),
      listing(11, 150, []),
      listing(12, 250, [whole('k', `${PRODUCT}\n`)]),
      listing(13, 400, [whole('k', `${PRODUCT}\n`)]),
    ],
    ...o,
  }
}

/** `confirmed`, or the kernel's reject code and UNSAT reason; an unarmed round is its producer reason. */
function causalCode(r: BlindExecCausalHostRound): string {
  const arming = buildBlindExecCausalRequest(r)
  if (arming.kind === 'unarmed') return `unarmed:${arming.reason}`
  const v = settleCausalProofRequest(arming.request)
  if (v.ok) return 'confirmed'
  const u = v.unsat as { reason?: string; code?: string }
  return `${v.rejectCode}:${u.reason ?? u.code}`
}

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
        ledger: causalLedger({ probeBody: JSON.stringify({ expr: tmpl(OP_A, OP_B), n: PRODUCT }) }),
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
          { name: 'big', contentSha256: '', content: { kind: 'withheld', reason: 'oversized' } },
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
      { ledger: causalLedger({ probeBody: JSON.stringify({ expr: `${OP_A}*${OP_B}` }) }) },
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
  assert.equal(blindExecWatchDueMs(r.ledger, r.pair, r.listings), 301)
  assert.equal(blindExecWatchDueMs(r.ledger, r.pair, [listing(1, 250, [])]), null)
})
