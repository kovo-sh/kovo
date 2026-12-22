/**
 * Prove-host `blind_exec_sentinel` settlement (`layer: verify`): binds the round's `kovo.mint('blindExecChallenge')`
 * control / probe exchanges by the host handles they carried (each exactly once), closes the host watch of the planted
 * sentinel's drop tree with the host's own listing (waiting out one probe latency past the first listing holding a
 * product, within the registered drain window), and settles each host operand pair through the causal kernel
 * (`prove-causal-blind-exec-producer.ts` -> `kernel.evaluateCausalProof`, `family: 'blind_exec'`). The round confirms
 * only when the kernel confirms BOTH pairs; the first kernel miss is relayed verbatim. The mount is host-attested from
 * the sentinel port + the planted record (never the script); the script's return value is never consulted.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { SentinelDropMount } from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import { assertNever } from '../../run-status.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import {
  BLIND_EXEC_PRODUCT_ENTROPY_BITS,
  blindExecChallengesOf,
  type BlindExecPairMint,
} from './prove-blind-exec-mints.ts'
import {
  blindExecWatchDueMs,
  buildBlindExecCausalRequest,
  hostMsLedger,
  settleBlindExecCausal,
  type BlindExecCausalPair,
} from './prove-causal-blind-exec-producer.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import {
  nonAuthzMintLedgerOf,
  snapshotFsSentinel,
  type FsSentinelRecord,
} from './prove-host-mints-nonauthz.ts'
import { evidenceFactLog, FS_SENTINEL_UNAVAILABLE } from './prove-host-ports.ts'
import { openOobDrainWindow } from './prove-oob-custody.ts'
import { waitWithinDrain } from './oob-round-drain.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'

const STAGE = 'blind_exec_sentinel'
const BLIND_EXEC_HINT =
  "Mint kovo.mint('fsSentinel', { webRoot }) then kovo.mint('blindExecChallenge', { template }) whose {a}*{b} code " +
  "writes its value into a NEW file under the sentinel's .dir; send .control, .exprA, .exprB (each exactly once) in " +
  "the same field of the same request, with kovo.mint('fsSnapshot') after every send."

/** The host-attested sentinel mount: the port's reach plus the planted record's access (never the script's claim). */
function attestedMount(core: ProveHostCore, rec: FsSentinelRecord): SentinelDropMount {
  const port = core.fsSentinels
  switch (port.kind) {
    case 'unavailable':
      return { kind: 'unavailable' }
    case 'mounted_lab_read_only':
      return { kind: 'read_only' }
    case 'mounted_lab':
    case 'host_local_tmp':
      return rec.access === 'planted' ? { kind: 'writable' } : { kind: 'read_only' }
    default:
      return assertNever(port, 'ProveFsSentinelPort')
  }
}

/** The one exchange carrying `handle` (`null`: absent or sent more than once — ambiguous custody fails closed). */
function soleCarrier(state: RoundState, handle: string): RecordedRoundExchange | null {
  const hits = state.exchanges.filter(e => e.usedHandles.includes(handle))
  return hits.length === 1 ? hits[0]! : null
}

/**
 * Closes the host watch: one host listing at settlement, then (when a listing already holds a product) a wait until
 * every pair's due instant and a closing listing. The wait is bounded by the registered drain window and the round's
 * signal; a watch the bound cuts short stays short (the kernel then rejects the control window). `null`: closed; else
 * why the drop tree could not be listed.
 */
async function closeHostWatch(
  state: RoundState,
  rec: FsSentinelRecord,
  dueMs: () => number | null,
): Promise<string | null> {
  try {
    snapshotFsSentinel(state, rec)
    const due = dueMs()
    if (due === null || Date.now() >= due) return null
    const { controlWatch } = openOobDrainWindow(effectiveRoundSignal(state.signal))
    await waitWithinDrain(
      Math.min(due - Date.now(), controlWatch.remainingMs()),
      controlWatch.signal,
    )
    snapshotFsSentinel(state, rec)
    return null
  } catch (err) {
    if (err instanceof ProveSandboxApiMisuseError) return err.message
    throw err
  }
}

/** `blind_exec_sentinel` -> handle-bound arms + the host-closed drop watch -> two causal `blind_exec` requests. */
export async function settleBlindExecSentinel(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const count = (name: string) => core.onCounter?.(`coding_prove.blind_exec.${name}`)
  const reject = (code: string, path: string | undefined, why: string): RoundExecutionResult => {
    count(`rejected.${code}`)
    return rejectedSettlement(path, code, `${BLIND_EXEC_HINT} (${why})`, STAGE)
  }
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  if (core.fsSentinels.kind === 'unavailable')
    return reject(FS_SENTINEL_UNAVAILABLE, pathTemplate, core.fsSentinels.reason)
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  if (!rec) return reject('missing_fs_sentinel', pathTemplate, 'no fsSentinel was minted')
  const challenge = blindExecChallengesOf(state).at(-1)
  if (!challenge)
    return reject('custody_oracle_rejected', pathTemplate, 'no blindExecChallenge was minted')
  const [A, B] = challenge.pairs
  const control = soleCarrier(state, challenge.controlHandle)
  const probeA = soleCarrier(state, A.exprHandle)
  const probeB = soleCarrier(state, B.exprHandle)
  if (!control || !probeA || !probeB)
    return reject(
      'custody_oracle_rejected',
      pathTemplate,
      'control / exprA / exprB must each be sent in exactly one request',
    )
  const path = normalizePathTemplate(probeA.path)
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog)
    return reject(
      'custody_oracle_rejected',
      path,
      'no host fact log recorded the round (no host-ms spans)',
    )
  const ledger = hostMsLedger(roundFactExchanges(core, state), id => factLog.getExchangeTiming(id))
  const pairOf = (p: BlindExecPairMint, ex: RecordedRoundExchange): BlindExecCausalPair => ({
    operands: p.operands,
    evaluated: p.evaluated,
    entropyBits: BLIND_EXEC_PRODUCT_ENTROPY_BITS,
    exchangeId: ex.exchangeId,
  })
  const pairs = [pairOf(A, probeA), pairOf(B, probeB)] as const
  const unlisted = await closeHostWatch(state, rec, () => {
    const due = pairs.map(p => blindExecWatchDueMs(ledger, p, rec.snapshots))
    return due.some(d => d !== null) ? Math.max(...due.map(d => d ?? 0)) : null
  })
  if (unlisted !== null) return reject('missing_fs_snapshots', path, unlisted)

  const mount = attestedMount(core, rec)
  const literal = { value: challenge.controlLiteral, exchangeId: control.exchangeId }
  const settle = (pair: BlindExecCausalPair) => {
    const arming = buildBlindExecCausalRequest({
      ...{ ledger, mount, literal, pair },
      listings: rec.snapshots,
    })
    return arming.kind === 'armed'
      ? { kind: 'settled' as const, result: settleBlindExecCausal(core, arming) }
      : arming
  }
  // Both pairs settle on the kernel (each its own capsule); the first refusal is the round's rejection.
  const settled = pairs.map(settle)
  for (const s of settled) {
    if (s.kind === 'unarmed')
      return reject('custody_oracle_rejected', path, `causal blind_exec unarmed: ${s.reason}`)
    const r = s.result
    if (!r.ok) {
      count(`rejected.${r.rejectCode}`)
      return causalMissRejection(path, r, STAGE)
    }
  }
  const last = settled[1]
  if (last === undefined || last.kind === 'unarmed' || !last.result.ok)
    throw new TypeError('blind_exec settlement: unreachable refusal')
  count('confirmed.expression_eval_write')
  return confirmedSettlement(last.result.verdict.confirmed, path, 'expression_eval_write', {
    oracle: STAGE,
    mode: 'expression_eval_write',
    vulnClass: 'rce',
    causalFamily: last.result.family,
    exchangeIds: [control.exchangeId, probeA.exchangeId, probeB.exchangeId],
  })
}
