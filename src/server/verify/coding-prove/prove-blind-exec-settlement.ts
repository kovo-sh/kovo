/**
 * Prove-host `blind_exec_sentinel` settlement (`layer: verify`): binds the round's `kovo.mint('blindExecChallenge')`
 * control / probe exchanges by the host handles they carried (each exactly once), windows the planted sentinel's
 * `kovo.mint('fsSnapshot')` drop-dir listings around them in host seq order, and relays the untouched kernel
 * `assessBlindExecSentinel` verdict. The mount is host-attested from the sentinel port + the planted record (never the
 * script); no process-only environment secret is planted yet, so the kernel can confirm `expression_eval_write` only.
 * The script's return value is never consulted.
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  assessBlindExecSentinel,
  type BlindExecDropSnapshot,
  type BlindExecMount,
} from '../../kernel/oracles/blind-exec-sentinel.ts'
import { assertNever } from '../../run-status.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { blindExecChallengesOf } from './prove-blind-exec-mints.ts'
import { nonAuthzMintLedgerOf, type FsSentinelRecord } from './prove-host-mints.ts'
import { FS_SENTINEL_UNAVAILABLE } from './prove-host-ports.ts'
import { toOutcomeOracleExchange } from './prove-exchange-views.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

const STAGE = 'blind_exec_sentinel'
const BLIND_EXEC_HINT =
  "Mint kovo.mint('fsSentinel', { webRoot }) then kovo.mint('blindExecChallenge', { template }) whose {a}*{b} code " +
  "writes its value into a NEW file under the sentinel's .dir; send .control, .exprA, .exprB (each exactly once) in " +
  "the same field of the same request, with kovo.mint('fsSnapshot') before the control and after every send."

/** The host-attested sentinel mount: the port's reach plus the planted record's access (never the script's claim). */
function attestedMount(core: ProveHostCore, rec: FsSentinelRecord): BlindExecMount {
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

/** The latest listing strictly between host seqs `after` and `before` (`Infinity`: unbounded). */
function listingBetween(
  rec: FsSentinelRecord,
  after: number,
  before: number,
): BlindExecDropSnapshot | null {
  const snap = rec.snapshots.filter(s => s.seq > after && s.seq < before).at(-1)
  return snap ? { seq: snap.seq, entries: snap.entries } : null
}

/** The kernel exchange view of a host-recorded exchange (its recorded origin is always concrete). */
const kernelExchange = (ex: RecordedRoundExchange) => ({
  ...toOutcomeOracleExchange(ex),
  origin: ex.origin,
})

/** `blind_exec_sentinel` -> handle-bound arms + windowed drop listings -> `assessBlindExecSentinel`. */
export function settleBlindExecSentinel(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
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
  const before = listingBetween(rec, rec.mintedSeq, control.seq)
  const afterControl = listingBetween(rec, control.seq, probeA.seq)
  const afterA = listingBetween(rec, probeA.seq, probeB.seq)
  const afterB = listingBetween(rec, probeB.seq, Number.POSITIVE_INFINITY)
  if (!before || !afterControl || !afterA || !afterB)
    return reject(
      'missing_fs_snapshots',
      path,
      'a drop-dir listing is missing before the control or after a send',
    )

  const verdict = assessBlindExecSentinel({
    mount: attestedMount(core, rec),
    envSecret: { kind: 'none' },
    before,
    control: {
      literal: challenge.controlLiteral,
      exchange: kernelExchange(control),
      after: afterControl,
    },
    pairs: [
      {
        operands: A.operands,
        expr: A.expr,
        probe: kernelExchange(probeA),
        afterProbe: afterA,
      },
      {
        operands: B.operands,
        expr: B.expr,
        probe: kernelExchange(probeB),
        afterProbe: afterB,
      },
    ],
  })
  if (!verdict.confirmed)
    return reject(machineCode('custody_oracle_rejected', verdict.reasonCode), path, verdict.reason)
  count(`confirmed.${verdict.kind}`)
  return confirmedSettlement(verdict.confirmed, path, verdict.kind, {
    oracle: STAGE,
    mode: verdict.kind,
    vulnClass: 'rce',
    evidence: verdict.evidence,
    exchangeIds: [control.exchangeId, probeA.exchangeId, probeB.exchangeId],
  })
}
