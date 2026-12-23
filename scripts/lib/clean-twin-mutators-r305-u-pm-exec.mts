/**
 * R3-05 clean-twin mutator Family U: Mode-2 `postMessage -> browser_exec` receipt forgeries (pure, deterministic, no
 * I/O, kernel-free: the scripts typecheck lane never loads the sealed kernel).
 *
 * Each variant rewrites one sealed fact of a confirming `browser_exec` causal capsule whose execution custody is a
 * `cross_origin_message` (`clean-twin-corpus-seeds.mts` `browserExecMessage`) into the DJ-CBR-1a red-team twin it
 * names, a clean twin the kernel must reject:
 *   - `fragment_leak` (M1): the receiving frame's URL carries the nonce in its `#fragment`;
 *   - `window_name_leak` (M1): the receiving frame's `window.name` carries the nonce;
 *   - `canary_self_attest` (M2): the nonce witness ran in the cross-site sender's origin, not the target's;
 *   - `opaque_receiver` (M3): the receiver is a sandboxed frame with the opaque `"null"` origin;
 *   - `other_frame_receipt` (M4): the receipt landed in a frame other than the executing frame;
 *   - `main_world_receipt` (M5): the receipt was recorded in the page's main world, not the isolated witness world;
 *   - `synthetic_receipt` (M5): the receipt is an untrusted (script-dispatched) `MessageEvent`;
 *   - `vacuous_twin` (M6): the replay twin's receipt also presented the nonce;
 *   - `receipt_after_witness` (order twin): the receipt's host span lands after the first nonce witness.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_PM_EXEC_VARIANTS = {
  forgePmExecMessageReceipt: [
    'fragment_leak',
    'window_name_leak',
    'canary_self_attest',
    'opaque_receiver',
    'other_frame_receipt',
    'main_world_receipt',
    'synthetic_receipt',
    'vacuous_twin',
    'receipt_after_witness',
  ],
} as const
export type R305PmExecMutatorName = keyof typeof R305_PM_EXEC_VARIANTS
type V = (typeof R305_PM_EXEC_VARIANTS)['forgePmExecMessageReceipt'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const copy = (v: Rec): Rec => JSON.parse(JSON.stringify(v)) as Rec

function forge(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
    return skip('not a causal capsule')
  const root = copy(s.snapshot)
  const causal = root.causal as Rec
  const custody = causal.sinkCustody
  if (causal.family !== 'browser_exec' || !isRec(custody)) return skip('not a browser_exec custody')
  const execution = custody.execution
  if (!isRec(execution) || execution.kind !== 'cross_origin_message' || !isRec(execution.message))
    return skip('execution is not a cross_origin_message')
  const message = execution.message
  const receipt = message.probeReceipt
  const twin = message.twinReceipt
  const nonce = isRec(custody.mint) ? custody.mint.nonce : undefined
  if (!isRec(receipt) || !isRec(twin) || typeof nonce !== 'string')
    return skip('no probe / twin receipt or minted nonce')
  const probe = custody.probe
  const witnesses =
    isRec(probe) && Array.isArray(probe.witnesses) ? probe.witnesses.filter(isRec) : []
  switch (variant) {
    case 'fragment_leak':
      if (typeof receipt.receiverUrl !== 'string') return skip('receipt has no receiver URL')
      receipt.receiverUrl = `${receipt.receiverUrl.split('#')[0]}#${nonce}`
      break
    case 'window_name_leak':
      receipt.windowName = nonce
      break
    case 'canary_self_attest':
      if (witnesses.length === 0 || typeof message.senderOrigin !== 'string')
        return skip('no nonce witness or sender origin')
      for (const w of witnesses) w.origin = message.senderOrigin
      break
    case 'opaque_receiver':
      receipt.receiverOrigin = 'null'
      twin.receiverOrigin = 'null'
      break
    case 'other_frame_receipt':
      receipt.frameId = `${String(receipt.frameId)}-other`
      break
    case 'main_world_receipt':
      receipt.world = 'main'
      break
    case 'synthetic_receipt':
      receipt.isTrusted = false
      break
    case 'vacuous_twin':
      twin.data = { kind: 'nonce' }
      break
    case 'receipt_after_witness': {
      const at = witnesses
        .map(w => w.observedAtMs)
        .filter((n): n is number => typeof n === 'number')
      if (at.length === 0) return skip('no timed nonce witness')
      const after = Math.max(...at) + 1
      receipt.hostSpan = { sent: after, done: after }
      break
    }
  }
  return done(s, root)
}

const forgePmExecMessageReceipt =
  (v: V): Mutate =>
  s =>
    forge(s, v)

export const R305_PM_EXEC_FACTORIES: {
  readonly [N in R305PmExecMutatorName]: (v: V) => Mutate
} = {
  forgePmExecMessageReceipt,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 19,
  variants: R305_PM_EXEC_VARIANTS,
  factories: R305_PM_EXEC_FACTORIES,
  families: {
    forgePmExecMessageReceipt: 'r305_u_pm_exec_message_receipt',
  },
} as const satisfies ParameterizedMutatorFamily<R305PmExecMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
