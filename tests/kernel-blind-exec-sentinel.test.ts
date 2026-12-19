/**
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
import {
  assessBlindExecSentinel,
  type BlindExecInput,
} from '../src/server/kernel/oracles/blind-exec-sentinel.ts'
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
