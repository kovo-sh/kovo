/**
 * One host `blind_exec` round as the causal producer (`prove-causal-blind-exec-producer.ts`) assembles it: a literal
 * control (host ms 100-110) then the probe (200-210) on the same operation, a writable planted sentinel, a >= 128-bit
 * host product and four drop listings (two quiet before the probe, two holding the product after it). Tests tweak one
 * host fact and settle the round on `settleCausalProofRequest`.
 */
import { createHash } from 'node:crypto'
import {
  settleCausalProofRequest,
  type CausalSealedEvaluation,
} from '../../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import { BLIND_EXEC_PRODUCT_ENTROPY_BITS } from '../../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import {
  buildBlindExecCausalRequest,
  type BlindExecCausalHostRound,
  type HostMsLedgerRow,
} from '../../src/server/verify/coding-prove/prove-causal-blind-exec-producer.ts'
import type { FsDropListing } from '../../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'

export const ORIGIN = 'http://blind-exec.unit.test'
export const OP_A = '99035203142830421991929937931'
export const OP_B = '87713485721984367123912749221'
export const PRODUCT = (BigInt(OP_A) * BigInt(OP_B)).toString()
export const HOST_LITERAL = 'kovo-inert-5f0c2a9e7b3d41c8a6e2f19d04b7c3e1'
export const AUTH = { authorization: 'Bearer member-fixture', 'content-type': 'application/json' }
export const FORM_AUTH = { ...AUTH, 'content-type': 'application/x-www-form-urlencoded' }
const DROP = '/tmp/kovo-fs-unit/drop'
export const tmpl = (a: string, b: string): string => `{{ write('${DROP}/k', ${a}*${b}) }}`
export const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')

type RowPatch = Partial<RawFactExchangeInput>

/** The round's host ledger: the literal control (100-110), then the probe (200-210), both host-ms stamped. */
export function causalLedger(
  o: { probe?: RowPatch; control?: RowPatch; unstamped?: true } = {},
): HostMsLedgerRow[] {
  const row = (exchangeId: string, seq: number, expr: string, at: number, patch: RowPatch = {}) =>
    ({
      exchangeId,
      seq,
      ...(o.unstamped
        ? {}
        : { sentOrder: at, doneOrder: at + 10, startedAtMs: at, endedAtMs: at + 10 }),
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/reports/preview',
      actorPersona: 'member',
      status: 200,
      requestHeaders: AUTH,
      requestBody: expr,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"queued":true}',
      ...patch,
    }) as HostMsLedgerRow
  return [
    row('control', 1, JSON.stringify({ expr: HOST_LITERAL }), 100, o.control),
    row('probe', 2, JSON.stringify({ expr: tmpl(OP_A, OP_B) }), 200, o.probe),
  ]
}

export const listing = (
  seq: number,
  atMs: number,
  entries: FsDropListing['entries'],
): FsDropListing => ({ seq, atMs, entries })

export const whole = (name: string, text: string) => ({
  name,
  contentSha256: sha(text),
  content: { kind: 'whole', text } as const,
  nonceCarriage: { kind: 'absent' } as const,
})

export function causalRound(o: Partial<BlindExecCausalHostRound> = {}): BlindExecCausalHostRound {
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
    actorBoundary: { actor: 'low' },
    ...o,
  }
}

/** The kernel verdict of an armed round (throws on a producer miss: the caller pinned an armed shape). */
export function causalSettle(r: BlindExecCausalHostRound): CausalSealedEvaluation {
  const arming = buildBlindExecCausalRequest(r)
  if (arming.kind === 'unarmed') throw new Error(`round unarmed: ${arming.reason}`)
  return settleCausalProofRequest(arming.request)
}

/** `confirmed`, or the kernel's reject code and UNSAT reason; an unarmed round is its producer reason. */
export function causalCode(r: BlindExecCausalHostRound): string {
  const arming = buildBlindExecCausalRequest(r)
  if (arming.kind === 'unarmed') return `unarmed:${arming.reason}`
  const v = settleCausalProofRequest(arming.request)
  if (v.ok) return 'confirmed'
  const u = v.unsat as { reason?: string; code?: string }
  return `${v.rejectCode}:${u.reason ?? u.code}`
}
