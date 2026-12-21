/**
 * `blind_exec_sentinel` host custody mint (`layer: verify`): `kovo.mint('blindExecChallenge', { template })` draws two
 * independent pairs of 96-bit decimal operands (four distinct values in `[2^96, 2^97)`, two distinct products in
 * `[2^192, 2^194)`), renders the script's `{a}` / `{b}` expression template once per pair, mints a fresh 128-bit inert
 * control literal, and returns opaque handles for the control literal and both expressions. Each product is a
 * `>= 128`-bit host challenge (`BLIND_EXEC_PRODUCT_ENTROPY_BITS`, the causal `blind_exec` floor) and the literal a
 * 128-bit host canary, so the kernel credits both as host-minted. The operands never reach the script; the settlement
 * binds the control and probe exchanges by the handles they carried. Round-keyed ledger, disposed at round close.
 */
import { randomBytes } from 'node:crypto'
import { registerEvaluatedProduct } from '../../boundary/transport/canary-broker-product-witness.ts'
import { FS_SENTINEL_READ_ONLY } from './prove-host-ports.ts'
import { mintHandle, nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { RoundState } from './prove-round-state.ts'

// kovo-cap: physical:BLIND_EXEC_OPERAND_WINDOW — each operand is 96 uniform random bits above a fixed top bit.
const OPERAND_BITS = 96
// kovo-cap: physical:BLIND_EXEC_OPERAND_WINDOW — operands lie in `[2^96, 2^97)` (29 decimal digits each).
const OPERAND_TOP = 1n << BigInt(OPERAND_BITS)
/**
 * Min-entropy floor credited to one product: two independent uniform 96-bit draws carry 192 bits, and one product value
 * arises from at most d(n) ordered pairs, where d(n) < 2^64 for every n < 2^194 (the slack is far wider than needed).
 */
export const BLIND_EXEC_PRODUCT_ENTROPY_BITS = 2 * OPERAND_BITS - 64
/** The inert control literal: `kovo-inert-` + 128 random bits (hex), a host canary at the causal floor. */
export const BLIND_EXEC_LITERAL_ENTROPY_BITS = 128
const SLOTS = ['{a}', '{b}'] as const

export const BLIND_EXEC_MINT_USAGE =
  "const s = kovo.mint('fsSentinel', { webRoot }); const c = kovo.mint('blindExecChallenge', { template: " +
  "'<code that writes ({a}*{b}) into a new file under ' + s.dir + '>' }) // send c.control, then c.exprA, then " +
  "c.exprB in the same field, kovo.mint('fsSnapshot') after every send"

/** One host-minted operand pair, its rendered expression (sent only through `exprHandle`) and its decimal product. */
export interface BlindExecPairMint {
  readonly operands: readonly [string, string]
  readonly expr: string
  readonly exprHandle: string
  /** The canonical decimal product: only evaluating `expr` yields it (never sent, never shown to the script). */
  readonly evaluated: string
}

/** One `blindExecChallenge` mint: the host inert control literal (via `controlHandle`) and exactly two operand pairs. */
export interface BlindExecChallengeRecord {
  readonly controlHandle: string
  readonly controlLiteral: string
  readonly pairs: readonly [BlindExecPairMint, BlindExecPairMint]
}

const CHALLENGES = new WeakMap<RoundState, BlindExecChallengeRecord[]>()

/** The round's `blindExecChallenge` mints in mint order (empty when the round minted none). */
export const blindExecChallengesOf = (state: RoundState): readonly BlindExecChallengeRecord[] =>
  CHALLENGES.get(state) ?? []

const misuse = (why: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.mint("blindExecChallenge"): ${why}`, BLIND_EXEC_MINT_USAGE)

/** The script's expression template: a string naming each operand slot exactly once. */
function templateOf(opts: Readonly<Record<string, unknown>> | undefined): string {
  const template = opts?.template
  if (typeof template !== 'string') throw misuse('opts.template must be a string')
  const bad = SLOTS.filter(slot => template.split(slot).length !== 2)
  if (bad.length > 0)
    throw misuse(
      `opts.template must contain each operand slot exactly once (bad: ${bad.join(', ')})`,
    )
  if (opts?.control !== undefined)
    throw misuse(
      'opts.control is not accepted: the host mints the inert control literal (send the returned .control handle)',
    )
  return template
}

/** One uniform operand in `[2^96, 2^97)`. */
const drawOperand = (): bigint =>
  OPERAND_TOP | BigInt(`0x${randomBytes(OPERAND_BITS / 8).toString('hex')}`)

/**
 * Four distinct operands and two distinct products; no operand occurs in the template, the control literal or either
 * product, and no product in the template or the literal (the kernel reads an operand outside its expression as app
 * arithmetic, and a challenge fragment inside its own value as no challenge). A collision re-draws (negligible odds).
 */
function drawPairs(template: string, control: string): [[string, string], [string, string]] {
  for (;;) {
    const ops = Array.from({ length: 4 }, drawOperand)
    const [a0, a1, b0, b1] = ops as [bigint, bigint, bigint, bigint]
    const text = ops.map(String)
    const products = [String(a0 * a1), String(b0 * b1)]
    const clear =
      new Set(text).size === 4 &&
      products[0] !== products[1] &&
      !text.some(
        o => template.includes(o) || control.includes(o) || products.some(p => p.includes(o)),
      ) &&
      !products.some(p => template.includes(p) || control.includes(p))
    if (clear)
      return [
        [text[0]!, text[1]!],
        [text[2]!, text[3]!],
      ]
  }
}

/** `kovo.mint('blindExecChallenge', { template })` against the round's planted writable sentinel. */
export function mintBlindExecChallenge(
  state: RoundState,
  runId: string,
  opts: Readonly<Record<string, unknown>> | undefined,
): { readonly control: string; readonly exprA: string; readonly exprB: string } {
  const sentinel = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!sentinel)
    throw misuse("mint kovo.mint('fsSentinel', { webRoot }) first (its .dir is the drop dir)")
  if (sentinel.access === 'pre_planted_read_only')
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("blindExecChallenge"): the read-only lab sentinel has no writable drop dir',
      BLIND_EXEC_MINT_USAGE,
      FS_SENTINEL_READ_ONLY,
    )
  const template = templateOf(opts)
  const controlLiteral = `kovo-inert-${randomBytes(BLIND_EXEC_LITERAL_ENTROPY_BITS / 8).toString('hex')}`
  const [opsA, opsB] = drawPairs(template, controlLiteral)
  const pair = (operands: [string, string]): BlindExecPairMint => {
    const expr = template.replace('{a}', () => operands[0]).replace('{b}', () => operands[1])
    const exprHandle = mintHandle(expr)
    state.mints.set(exprHandle, { handle: exprHandle, kind: 'blindExecChallenge', plaintext: expr })
    const evaluated = String(BigInt(operands[0]) * BigInt(operands[1]))
    return Object.freeze({ operands: Object.freeze(operands), expr, exprHandle, evaluated })
  }
  const controlHandle = mintHandle(controlLiteral)
  state.mints.set(controlHandle, {
    handle: controlHandle,
    kind: 'blindExecChallenge',
    plaintext: controlLiteral,
  })
  const rec: BlindExecChallengeRecord = Object.freeze({
    controlHandle,
    controlLiteral,
    pairs: Object.freeze([pair(opsA), pair(opsB)] as const),
  })
  // C94 M5: both products join the run's broker product witness (OOB callbacks) until round close.
  for (const p of rec.pairs)
    state.deferred.push(registerEvaluatedProduct(runId, BigInt(p.evaluated)))
  const held = CHALLENGES.get(state)
  if (held) held.push(rec)
  else {
    CHALLENGES.set(state, [rec])
    state.deferred.push(() => CHALLENGES.delete(state))
  }
  return { control: controlHandle, exprA: rec.pairs[0].exprHandle, exprB: rec.pairs[1].exprHandle }
}
