/**
 * `blind_exec_sentinel` host custody mint (`layer: verify`): `kovo.mint('blindExecChallenge', { template, control? })`
 * draws two independent pairs of 31-bit decimal operands (four distinct values in `[2^30, 2^31)`, two distinct
 * products: the kernel's entropy floor), renders the script's `{a}` / `{b}` expression template once per pair, and
 * returns opaque handles for the inert control literal and both expressions. The operands never reach the script; the
 * settlement binds the control and probe exchanges by the handles they carried and reads the round's
 * `kovo.mint('fsSnapshot')` listings of the planted sentinel's drop dir. Round-keyed ledger, disposed at round close.
 */
import { randomBytes, randomInt } from 'node:crypto'
import { registerEvaluatedProduct } from '../../boundary/transport/canary-broker-product-witness.ts'
import { FS_SENTINEL_READ_ONLY } from './prove-host-ports.ts'
import { mintHandle, nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import type { RoundState } from './prove-round-state.ts'

// kovo-cap: physical:BLIND_EXEC_OPERAND_WINDOW — the kernel's 31-bit operand window `[2^30, 2^31)`.
const OPERAND_LOW = 2 ** 30
// kovo-cap: physical:BLIND_EXEC_OPERAND_WINDOW — exclusive upper bound of the kernel's operand window.
const OPERAND_HIGH = 2 ** 31
const SLOTS = ['{a}', '{b}'] as const

export const BLIND_EXEC_MINT_USAGE =
  "const s = kovo.mint('fsSentinel', { webRoot }); const c = kovo.mint('blindExecChallenge', { template: " +
  "'<code that writes ({a}*{b}) into a new file under ' + s.dir + '>' }) // send c.control, then c.exprA, then " +
  "c.exprB in the same field, kovo.mint('fsSnapshot') before the control and after every send"

/** One host-minted operand pair and its rendered expression (sent only through `exprHandle`). */
export interface BlindExecPairMint {
  readonly operands: readonly [string, string]
  readonly expr: string
  readonly exprHandle: string
}

/** One `blindExecChallenge` mint: the inert control literal (via `controlHandle`) and exactly two operand pairs. */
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
  return template
}

/** The inert control literal: the script's ordinary field value, else a host-minted inert token. */
function controlLiteralOf(opts: Readonly<Record<string, unknown>> | undefined): string {
  const control = opts?.control
  if (control === undefined) return `kovo-inert-${randomBytes(6).toString('hex')}`
  if (typeof control !== 'string' || control === '')
    throw misuse(
      'opts.control must be a non-empty string (the ordinary value of the expression field)',
    )
  return control
}

/**
 * Four distinct operands and two distinct products, none occurring in the template or the control literal (the kernel
 * reads an operand outside its expression as app arithmetic). A collision re-draws (probability below 1e-8 per draw).
 */
function drawOperands(template: string, control: string): [[string, string], [string, string]] {
  for (;;) {
    const ops = Array.from({ length: 4 }, () => String(randomInt(OPERAND_LOW, OPERAND_HIGH)))
    const [a0, a1, b0, b1] = ops as [string, string, string, string]
    const distinct = new Set(ops).size === 4
    const products = BigInt(a0) * BigInt(a1) !== BigInt(b0) * BigInt(b1)
    if (distinct && products && !ops.some(o => template.includes(o) || control.includes(o)))
      return [
        [a0, a1],
        [b0, b1],
      ]
  }
}

/** `kovo.mint('blindExecChallenge', { template, control? })` against the round's planted writable sentinel. */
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
  const controlLiteral = controlLiteralOf(opts)
  const [opsA, opsB] = drawOperands(template, controlLiteral)
  const pair = (operands: [string, string]): BlindExecPairMint => {
    const expr = template.replace('{a}', () => operands[0]).replace('{b}', () => operands[1])
    const exprHandle = mintHandle(expr)
    state.mints.set(exprHandle, { handle: exprHandle, kind: 'blindExecChallenge', plaintext: expr })
    return Object.freeze({ operands: Object.freeze(operands), expr, exprHandle })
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
    state.deferred.push(
      registerEvaluatedProduct(runId, BigInt(p.operands[0]) * BigInt(p.operands[1])),
    )
  const held = CHALLENGES.get(state)
  if (held) held.push(rec)
  else {
    CHALLENGES.set(state, [rec])
    state.deferred.push(() => CHALLENGES.delete(state))
  }
  return { control: controlHandle, exprA: rec.pairs[0].exprHandle, exprB: rec.pairs[1].exprHandle }
}
