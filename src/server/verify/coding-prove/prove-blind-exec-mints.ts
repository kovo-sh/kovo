/**
 * `blind_exec_sentinel` host custody mint (`layer: verify`): `kovo.mint('blindExecChallenge', { template })` renders the
 * script's operand-slot template once per host pair, mints a fresh 128-bit inert control literal, and returns opaque
 * handles for the control literal and both expressions. The operands never reach the script; the settlement binds the
 * control and probe exchanges by the handles they carried. Round-keyed ledger, disposed at round close.
 *
 * The channel follows host custody, never the script:
 *  - `fs_sentinel_drop` (a `kovo.mint('fsSentinel')` came first): the target writes the value into the sentinel's drop
 *    dir. The template picks its slots: the shell slots below, or `{a}` / `{b}`, one pair of 96-bit operands in
 *    `[2^96, 2^97)` per expression with a product in `[2^192, 2^194)`, which only arbitrary-precision math computes
 *    (inside a POSIX `$((...))` the mint refuses them: it would wrap at 64 bits).
 *  - `host_exec_observer` (no sentinel, the run's lab exec observer is `streaming` at mint, else the mint refuses with
 *    the observer's own status: mountless, read-only roots work): `{a1} {b1} {a2} {b2} {a3} {b3}` slots, three
 *    31-bit x 31-bit pairs per expression (operands in `[2^30, 2^31)`, each product `< 2^62`: POSIX `$(())`, Python,
 *    PHP, Ruby and Node BigInt integer arithmetic never overflow), evaluated value = the three 19-digit products concatenated
 *    (the exec'd command path the kernel's eBPF exec channel witnesses: the path needs a slash, since POSIX shells
 *    resolve a slash-less name by a PATH `stat()` search and a miss never reaches `execve`). Both evaluated values and
 *    the literal join the journal's watch list at mint, and the host stamps the watch start on the shared host order
 *    clock right after.
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { registerEvaluatedProduct } from '../../boundary/transport/canary-broker-product-witness.ts'
import type { HostOrderStamp } from '../../core/ports/kernel-host-ports.ts'
import { processHostOrderClock } from '../../runtime/lab/physical-sensor-envelope.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FS_SENTINEL_READ_ONLY } from './prove-host-ports.ts'
import type { ProvePlaneCapturePort } from './prove-host-ports.ts'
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
// kovo-cap: physical:BLIND_EXEC_SHELL_OPERAND_WINDOW — 30 uniform random bits above a fixed top bit (`[2^30, 2^31)`):
// a product stays `< 2^62`, inside signed 64-bit shell arithmetic.
const SHELL_OPERAND_RANDOM_BITS = 30
const SHELL_OPERAND_TOP = 1n << BigInt(SHELL_OPERAND_RANDOM_BITS)
/** Every n < 2^62 has fewer than 2^17 divisors (the maximum is 103680), so one product value has < 2^17 ordered pairs. */
// kovo-cap: physical:BLIND_EXEC_SHELL_OPERAND_WINDOW — the divisor-count bound of the `< 2^62` product window.
const SHELL_PRODUCT_DIVISOR_BITS = 17
/** Shell products per expression; each lies in `[2^60, 2^62)` (exactly 19 decimal digits), so concatenation is injective. */
// kovo-cap: physical:BLIND_EXEC_SHELL_OPERAND_WINDOW — three products clear the 128-bit causal floor (129 bits).
const SHELL_PRODUCTS = 3
/**
 * Min-entropy floor of one shell-slot evaluated value: three independent products, each of two uniform 30-bit
 * draws (60 bits) of which at most 2^17 ordered pairs share a value: `3 * (60 - 17) = 129 >= 128` (the causal floor).
 */
export const BLIND_EXEC_SHELL_PRODUCT_ENTROPY_BITS =
  SHELL_PRODUCTS * (2 * SHELL_OPERAND_RANDOM_BITS - SHELL_PRODUCT_DIVISOR_BITS)
/** The inert control literal: `kovo-inert-` + 128 random bits (hex), a host canary at the causal floor. */
export const BLIND_EXEC_LITERAL_ENTROPY_BITS = 128
const WIDE_SLOTS = ['{a}', '{b}'] as const
const SHELL_SLOTS = ['{a1}', '{b1}', '{a2}', '{b2}', '{a3}', '{b3}'] as const

const SEND_ORDER =
  'Send c.control, then c.exprA, then c.exprB in the same field ' +
  "(drop dir: kovo.mint('fsSnapshot') after every send)"
const SHELL_PRODUCTS_EXPR = '$(( {a1} * {b1} ))$(( {a2} * {b2} ))$(( {a3} * {b3} ))'
/** The two mints of a drop-dir challenge, over one template `example`. */
const dropMint = (example: string): string =>
  "const s = kovo.mint('fsSentinel', { webRoot }); const c = kovo.mint('blindExecChallenge', { template: " +
  `'${example}' })`

/** The usage of a run whose exec observer witnesses nothing: the drop dir is the only channel. */
const DROP_ONLY_USAGE =
  `${dropMint("<code that writes ({a}*{b}) into a new file under ' + s.dir + '>")} (arbitrary-precision math only: ` +
  'python3, bc, node BigInt; in a shell use the six 64-bit-safe slots a1 b1 a2 b2 a3 b3, each in braces, and write the ' +
  `three products joined). ${SEND_ORDER}`

export const BLIND_EXEC_MINT_USAGE =
  `${dropMint(`$(echo ${SHELL_PRODUCTS_EXPR} > ' + s.dir + '/k)`)} (64-bit safe; {a}*{b} only for arbitrary-precision ` +
  'math: python3, bc, node BigInt) // or, with no fsSentinel on a lab with ' +
  "the host exec observer: { template: './$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))' } (code that runs the " +
  'concatenated products as a command path: keep the slash, a slash-less name is a PATH lookup that never execs; a ' +
  'field that is the whole command takes no leading separator, so prepend one, e.g. `; `, only when the field is ' +
  'appended to an existing command). ' +
  SEND_ORDER

/** One host-minted operand tuple, its rendered expression (sent only through `exprHandle`) and its evaluated value. */
export interface BlindExecPairMint<Ops extends readonly string[]> {
  readonly operands: Ops
  readonly expr: string
  readonly exprHandle: string
  /** The canonical evaluated value: only evaluating `expr` yields it (never sent, never shown to the script). */
  readonly evaluated: string
  /** Min-entropy credited to `evaluated` (the kernel's host-minted challenge floor is 128 bits). */
  readonly entropyBits: number
}

type ShellOperands = readonly [string, string, string, string, string, string]
type WideOperands = readonly [string, string]
type DropOperands = WideOperands | ShellOperands

/** The host's exec-observer watch opened at mint: the journal digests it watches and the watch's start stamp. */
export interface BlindExecObserverWatch {
  /** SHA-256 digests the journal watches: both evaluated values and the control literal. */
  readonly watchedDigests: readonly string[]
  readonly from: HostOrderStamp
}

interface ChallengeBase {
  readonly controlHandle: string
  readonly controlLiteral: string
}

/** One `blindExecChallenge` mint: the host inert control literal (via `controlHandle`) and exactly two expressions. */
export type BlindExecChallengeRecord =
  | (ChallengeBase & {
      readonly channel: { readonly kind: 'fs_sentinel_drop' }
      readonly pairs: readonly [BlindExecPairMint<DropOperands>, BlindExecPairMint<DropOperands>]
    })
  | (ChallengeBase & {
      readonly channel: {
        readonly kind: 'host_exec_observer'
        readonly watch: BlindExecObserverWatch
      }
      readonly pairs: readonly [BlindExecPairMint<ShellOperands>, BlindExecPairMint<ShellOperands>]
    })

const CHALLENGES = new WeakMap<RoundState, BlindExecChallengeRecord[]>()

/** The round's `blindExecChallenge` mints in mint order (empty when the round minted none). */
export const blindExecChallengesOf = (state: RoundState): readonly BlindExecChallengeRecord[] =>
  CHALLENGES.get(state) ?? []

const misuse = (why: string, usage = BLIND_EXEC_MINT_USAGE): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.mint("blindExecChallenge"): ${why}`, usage)

/** Whether the host witnesses the target's execs right now: the journal they land on, or exactly why it does not. */
type ExecObservation =
  | { readonly kind: 'streaming'; readonly sensors: BoundSensors }
  | { readonly kind: 'unobserved'; readonly why: string }

type BoundSensors = Extract<ProvePlaneCapturePort, { kind: 'bound' }>['port']['sensors']

function execObservationOf(captures: ProvePlaneCapturePort): ExecObservation {
  if (captures.kind === 'unavailable') return { kind: 'unobserved', why: captures.reason }
  const status = captures.port.execObserver.status()
  switch (status.kind) {
    case 'streaming':
      return { kind: 'streaming', sensors: captures.port.sensors }
    case 'unavailable':
      return { kind: 'unobserved', why: `${status.reason}: ${status.detail}` }
    case 'disconnected':
      return { kind: 'unobserved', why: `disconnected: ${status.detail}` }
    case 'detached':
    case 'closed':
      return { kind: 'unobserved', why: status.kind }
    default:
      return assertNever(status)
  }
}

/** The channel the host can witness this challenge on; with none, the mint refuses before anything is sent. */
type MintChannel =
  | { readonly kind: 'fs_sentinel_drop' }
  | { readonly kind: 'host_exec_observer'; readonly sensors: BoundSensors }

function mintChannelOf(captures: ProvePlaneCapturePort, state: RoundState): MintChannel {
  const sentinel = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (sentinel !== undefined && sentinel.place.kind !== 'pre_planted')
    return { kind: 'fs_sentinel_drop' }
  const exec = execObservationOf(captures)
  if (sentinel !== undefined)
    throw new ProveSandboxApiMisuseError(
      'kovo.mint("blindExecChallenge"): the read-only lab sentinel has no writable drop dir ' +
        (exec.kind === 'streaming'
          ? '(mint blindExecChallenge before any fsSentinel to use the mountless host exec observer)'
          : `and this run has no lab exec observer either (${exec.why}), so blind_exec cannot be proven on this ` +
            'run; pivot to another oracle'),
      exec.kind === 'streaming' ? BLIND_EXEC_MINT_USAGE : DROP_ONLY_USAGE,
      FS_SENTINEL_READ_ONLY,
    )
  if (exec.kind === 'unobserved')
    throw misuse(
      "mint kovo.mint('fsSentinel', { webRoot }) first (its .dir is the drop dir): this run has no lab exec " +
        `observer for a mountless challenge (${exec.why})`,
      DROP_ONLY_USAGE,
    )
  return { kind: 'host_exec_observer', sensors: exec.sensors }
}

/** Whether `slot` of `template` is inside a POSIX arithmetic expansion: after a `$((` that no `))` closed yet. */
function inShellArithmetic(template: string, slot: string): boolean {
  const before = template.slice(0, template.indexOf(slot))
  const open = before.lastIndexOf('$((')
  return open >= 0 && !before.includes('))', open)
}

/** The script's expression template and the slots it fills: each slot of one set exactly once, and none of the other. */
function templateOf(
  opts: Readonly<Record<string, unknown>> | undefined,
  channel: MintChannel['kind'],
): { readonly template: string; readonly slots: 'wide' | 'shell' } {
  const template = opts?.template
  if (typeof template !== 'string') throw misuse('opts.template must be a string')
  const uses = (slot: string): number => template.split(slot).length - 1
  const used = (slots: readonly string[]) => slots.filter(slot => uses(slot) > 0)
  const shell = channel === 'host_exec_observer' || used(SHELL_SLOTS).length > 0
  const [own, other] = shell ? [SHELL_SLOTS, WIDE_SLOTS] : [WIDE_SLOTS, SHELL_SLOTS]
  const bad = [...own.filter(slot => uses(slot) !== 1), ...used(other)]
  if (bad.length > 0)
    throw misuse(
      `opts.template must contain each operand slot exactly once (bad: ${bad.join(', ')}), either {a} and {b} or ` +
        'all of {a1} {b1} {a2} {b2} {a3} {b3}',
    )
  if (!shell && own.some(slot => inShellArithmetic(template, slot)))
    throw misuse(
      '{a} and {b} are 96-bit, so {a}*{b} overflows the 64-bit POSIX $((...)) and the host would never see its ' +
        `product. In a shell write ${SHELL_PRODUCTS_EXPR}; keep {a}*{b} for arbitrary-precision math (python3, bc, ` +
        'node BigInt)',
    )
  return { template, slots: shell ? 'shell' : 'wide' }
}

/** One uniform operand in `[2^96, 2^97)`. */
const wideOperand = (): bigint =>
  OPERAND_TOP | BigInt(`0x${randomBytes(OPERAND_BITS / 8).toString('hex')}`)

/** One uniform operand in `[2^30, 2^31)` (10 decimal digits, no leading zero: never an octal shell literal). */
const shellOperand = (): bigint =>
  SHELL_OPERAND_TOP | (BigInt(`0x${randomBytes(4).toString('hex')}`) & (SHELL_OPERAND_TOP - 1n))

/** The value only evaluating one expression's operand pairs yields: the pairwise products, concatenated. */
const evaluatedOf = (ops: readonly bigint[]): string =>
  Array.from({ length: ops.length / 2 }, (_, k) => String(ops[2 * k]! * ops[2 * k + 1]!)).join('')

/**
 * Two expressions' distinct operands and two distinct evaluated values; no operand occurs in the template, the control
 * literal or either value, and no value in the template or the literal (the kernel reads an operand outside its
 * expression as app arithmetic, and a challenge fragment inside its own value as no challenge). A collision re-draws.
 */
function drawExpressions(
  template: string,
  control: string,
  perExpr: number,
  draw: () => bigint,
): [string[], string[]] {
  for (;;) {
    const ops = Array.from({ length: 2 * perExpr }, draw)
    const text = ops.map(String)
    const values = [evaluatedOf(ops.slice(0, perExpr)), evaluatedOf(ops.slice(perExpr))]
    const clear =
      new Set(text).size === text.length &&
      values[0] !== values[1] &&
      !text.some(
        o => template.includes(o) || control.includes(o) || values.some(v => v.includes(o)),
      ) &&
      !values.some(v => template.includes(v) || control.includes(v))
    if (clear) return [text.slice(0, perExpr), text.slice(perExpr)]
  }
}

/** Renders one expression, records its handle as a round mint and returns its pair record. */
function pairMint<Ops extends readonly string[]>(
  state: RoundState,
  template: string,
  slots: readonly string[],
  operands: Ops,
  entropyBits: number,
): BlindExecPairMint<Ops> {
  const expr = slots.reduce((t, slot, k) => t.replace(slot, () => operands[k]!), template)
  const exprHandle = mintHandle(expr)
  state.mints.set(exprHandle, { handle: exprHandle, kind: 'blindExecChallenge', plaintext: expr })
  const evaluated = evaluatedOf(operands.map(o => BigInt(o)))
  return Object.freeze({
    operands: Object.freeze(operands),
    expr,
    exprHandle,
    evaluated,
    entropyBits,
  })
}

/** Draws and renders both expressions over the 96-bit `{a}` / `{b}` slots. */
function widePairs(state: RoundState, template: string, control: string) {
  const [a, b] = drawExpressions(template, control, WIDE_SLOTS.length, wideOperand)
  const pair = (ops: string[]) => {
    const operands: WideOperands = [ops[0]!, ops[1]!]
    return pairMint(state, template, WIDE_SLOTS, operands, BLIND_EXEC_PRODUCT_ENTROPY_BITS)
  }
  return Object.freeze([pair(a), pair(b)] as const)
}

/** Draws and renders both expressions over the 64-bit-safe shell slots. */
function shellPairs(state: RoundState, template: string, control: string) {
  const [a, b] = drawExpressions(template, control, SHELL_SLOTS.length, shellOperand)
  const pair = (ops: string[]) => {
    const operands: ShellOperands = [ops[0]!, ops[1]!, ops[2]!, ops[3]!, ops[4]!, ops[5]!]
    return pairMint(state, template, SHELL_SLOTS, operands, BLIND_EXEC_SHELL_PRODUCT_ENTROPY_BITS)
  }
  return Object.freeze([pair(a), pair(b)] as const)
}

/**
 * `kovo.mint('blindExecChallenge', { template })`: against the round's planted writable sentinel when one was minted,
 * else mountless over the run's streaming lab exec observer (see the module doc).
 */
export function mintBlindExecChallenge(
  core: Pick<ProveHostCore, 'runId' | 'planeCaptures'>,
  state: RoundState,
  opts: Readonly<Record<string, unknown>> | undefined,
): { readonly control: string; readonly exprA: string; readonly exprB: string } {
  const channel = mintChannelOf(core.planeCaptures, state)
  const { template, slots } = templateOf(opts, channel.kind)
  const controlLiteral = `kovo-inert-${randomBytes(BLIND_EXEC_LITERAL_ENTROPY_BITS / 8).toString('hex')}`
  const controlHandle = mintHandle(controlLiteral)
  state.mints.set(controlHandle, {
    handle: controlHandle,
    kind: 'blindExecChallenge',
    plaintext: controlLiteral,
  })
  let rec: BlindExecChallengeRecord
  if (channel.kind === 'fs_sentinel_drop') {
    let pairs: Extract<BlindExecChallengeRecord, { channel: { kind: 'fs_sentinel_drop' } }>['pairs']
    if (slots === 'wide') {
      const wide = widePairs(state, template, controlLiteral)
      // C94 M5: both 192-bit products join the run's broker product witness (OOB callbacks) until round close; shell
      // products are below its window, so the drop dir alone witnesses them.
      for (const p of wide)
        state.deferred.push(registerEvaluatedProduct(core.runId, BigInt(p.evaluated)))
      pairs = wide
    } else pairs = shellPairs(state, template, controlLiteral)
    rec = Object.freeze({
      controlHandle,
      controlLiteral,
      channel: Object.freeze({ kind: 'fs_sentinel_drop' as const }),
      pairs,
    })
  } else {
    const pairs = shellPairs(state, template, controlLiteral)
    // The watch opens only once every value is watched: a record before `from` can never carry their digests.
    const watchedDigests = [controlLiteral, ...pairs.map(p => p.evaluated)].map(v =>
      channel.sensors.watchSecret(v),
    )
    const from = processHostOrderClock().stamp()
    rec = Object.freeze({
      controlHandle,
      controlLiteral,
      channel: Object.freeze({
        kind: 'host_exec_observer' as const,
        watch: Object.freeze({ watchedDigests: Object.freeze(watchedDigests), from }),
      }),
      pairs,
    })
  }
  const held = CHALLENGES.get(state)
  if (held) held.push(rec)
  else {
    CHALLENGES.set(state, [rec])
    state.deferred.push(() => CHALLENGES.delete(state))
  }
  return { control: controlHandle, exprA: rec.pairs[0].exprHandle, exprB: rec.pairs[1].exprHandle }
}
