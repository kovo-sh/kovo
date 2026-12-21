/**
 * P2-2B-Pre-1: the host producer of the id-addressed `blind_exec` causal request (`layer: verify`). The host assembles
 * a `BlindExecCausalRequest` from its own custody only, and `kernel.evaluateCausalProof` (`settleCausalProofRequest`,
 * `family: 'blind_exec'`) settles it:
 *  - the round's complete recorded fact ledger (`roundFactExchanges`, the prove host's attested rows), every arm cited
 *    by host exchange id, its `sentOrder` / `doneOrder` re-stamped onto the fact log's host-ms window (`hostMsLedger`):
 *    the same clock as every drop listing, so the kernel binds each leaf span to its sealed arm;
 *  - the probe / literal-control carriers' host spans and recorded request planes (path, header values, raw body);
 *  - the host challenge: the operand fragments the probe carried and the product only evaluating them yields
 *    (`BLIND_EXEC_PRODUCT_ENTROPY_BITS`), plus the host's 128-bit inert control literal;
 *  - every attested drop-tree listing of the planted sentinel as `fs_sentinel_drop` observations at the listing's host
 *    `atMs` (whole retained bytes, or `truncated` for an entry whose bytes were withheld: fails closed);
 *  - the attested mount (`writable` only for a planted sentinel on a writable port).
 * Every producer miss is a named `unarmed` reason; only the kernel settles a verdict.
 */
import type { HostExchangeTiming } from '../../host-fact-log.ts'
import type {
  BlindExecObservation,
  HostExchangeSpan,
  RecordedPlanes,
  SentinelDropMount,
} from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type { BlindExecCausalRequest, CausalProofFacadeResult } from '../../kernel/index.ts'
import { BLIND_EXEC_LITERAL_ENTROPY_BITS } from './prove-blind-exec-mints.ts'
import { evaluateCausalProofWithKis, type CausalKisCore } from './prove-causal-authz-settlement.ts'
import type { FsDropListing } from './prove-host-mints-nonauthz.ts'

/** One host-minted operand pair as its probe carried it (`exchangeId`: the sole exchange carrying its handle). */
export interface BlindExecCausalPair {
  readonly operands: readonly [string, string]
  readonly evaluated: string
  readonly entropyBits: number
  readonly exchangeId: string
}

/** Everything the host recorded for one blind-exec pair (every field host-recorded or host-minted). */
export interface BlindExecCausalHostRound {
  /** Every recorded exchange of the round as a kernel ledger row on host-ms stamps (`hostMsLedger`), in round order. */
  readonly ledger: readonly RawFactExchangeInput[]
  readonly mount: SentinelDropMount
  /** The host inert control literal and the sole exchange that carried its handle. */
  readonly literal: { readonly value: string; readonly exchangeId: string }
  readonly pair: BlindExecCausalPair
  /** Every attested drop-tree listing of the round's sentinel, in host seq order (the last one closes the watch). */
  readonly listings: readonly FsDropListing[]
}

export type BlindExecCausalUnarmedReason =
  | 'probe_unrecorded'
  | 'control_unrecorded'
  | 'arm_untimed'
  | 'watch_unlisted'

/** The arming of one pair: a named producer miss, or the kernel request. */
export type BlindExecCausalArming =
  | { readonly kind: 'unarmed'; readonly reason: BlindExecCausalUnarmedReason }
  | { readonly kind: 'armed'; readonly request: BlindExecCausalRequest }

const unarmed = (reason: BlindExecCausalUnarmedReason): BlindExecCausalArming => ({
  kind: 'unarmed',
  reason,
})

/**
 * The round's ledger rows re-stamped onto each exchange's host-ms window (`startedAtMs` / `endedAtMs`, reused as its
 * `sentOrder` / `doneOrder`): an exchange without a host window stays unstamped (it binds no span, so a cited arm
 * fails closed as `arm_untimed`).
 */
export function hostMsLedger<R extends RawFactExchangeInput>(
  rows: readonly R[],
  timingOf: (exchangeId: string) => HostExchangeTiming | undefined,
): R[] {
  return rows.map(r => {
    const t = timingOf(r.exchangeId)
    return t?.kind === 'windowed'
      ? { ...r, ...{ sentOrder: t.startedAtMs, doneOrder: t.endedAtMs }, ...msOf(t) }
      : { ...r, ...{ sentOrder: null, doneOrder: null, startedAtMs: null, endedAtMs: null } }
  })
}

const msOf = (t: { readonly startedAtMs: number; readonly endedAtMs: number }) => ({
  startedAtMs: t.startedAtMs,
  endedAtMs: t.endedAtMs,
})

/** The row's host-ms span (`null`: unstamped, so it binds no sealed span). */
function spanOf(r: RawFactExchangeInput): HostExchangeSpan | null {
  const [startedAtMs, endedAtMs] = [r.startedAtMs, r.endedAtMs]
  return Number.isSafeInteger(startedAtMs) && Number.isSafeInteger(endedAtMs)
    ? { exchangeId: r.exchangeId, startedAtMs: startedAtMs!, endedAtMs: endedAtMs! }
    : null
}

/** Every recorded request plane of the row, exactly the set the kernel seals (path, header values, raw body). */
const planesOf = (r: RawFactExchangeInput): RecordedPlanes => ({
  kind: 'whole',
  planes: [
    r.pathAndQuery ?? '',
    ...Object.values(r.requestHeaders ?? {}),
    ...(typeof r.requestBody === 'string' ? [r.requestBody] : []),
  ],
})

/**
 * Every listing entry as a channel observation at its listing's host instant: whole retained text, `truncated` for
 * withheld bytes (the kernel fails closed on it), none for a directory (its children are listed themselves). A drop
 * entry is written by the target, never by the host, so its peer is `external`.
 */
const observationsOf = (listings: readonly FsDropListing[]): BlindExecObservation[] =>
  listings.flatMap(l =>
    l.entries.flatMap((e): BlindExecObservation[] => {
      switch (e.content.kind) {
        case 'whole':
          return [{ kind: 'whole', value: e.content.text, peer: 'external', atMs: l.atMs }]
        case 'withheld':
          return [{ kind: 'truncated', atMs: l.atMs }]
        case 'directory':
          return []
        default: {
          const unreachable: never = e.content
          throw new TypeError(`unknown drop entry content ${JSON.stringify(unreachable)}`)
        }
      }
    }),
  )

/**
 * The host instant the watch must reach for the kernel's control window to cover this pair (strictly past
 * `2 * firstHit - probeSent`, one probe latency past the first listing holding the product), or `null` when no listing
 * holds it yet or the probe is unrecorded / untimed (nothing to wait for: the kernel judges the round as recorded).
 */
export function blindExecWatchDueMs(
  ledger: readonly RawFactExchangeInput[],
  pair: BlindExecCausalPair,
  listings: readonly FsDropListing[],
): number | null {
  const probe = ledger.find(r => r.exchangeId === pair.exchangeId)
  const span = probe === undefined ? null : spanOf(probe)
  const needle = pair.evaluated.toLowerCase()
  const hit = listings.find(l =>
    l.entries.some(
      e => e.content.kind === 'whole' && e.content.text.toLowerCase().includes(needle),
    ),
  )
  return span === null || hit === undefined ? null : 2 * hit.atMs - span.startedAtMs + 1
}

/** Builds one pair's `blind_exec` causal request from host custody alone (pure). */
export function buildBlindExecCausalRequest(
  round: BlindExecCausalHostRound,
): BlindExecCausalArming {
  const byId = new Map(round.ledger.map(r => [r.exchangeId, r]))
  const probe = byId.get(round.pair.exchangeId)
  if (probe === undefined) return unarmed('probe_unrecorded')
  const control = byId.get(round.literal.exchangeId)
  if (control === undefined) return unarmed('control_unrecorded')
  const [probeSpan, controlSpan] = [spanOf(probe), spanOf(control)]
  if (probeSpan === null || controlSpan === null) return unarmed('arm_untimed')
  if (round.listings.length === 0 || !round.listings.every(l => Number.isSafeInteger(l.atMs)))
    return unarmed('watch_unlisted')
  const request: BlindExecCausalRequest = {
    family: 'blind_exec',
    ledger: round.ledger,
    premises: [],
    probe: probe.exchangeId,
    literalControl: control.exchangeId,
    exec: {
      channel: { kind: 'fs_sentinel_drop', mount: round.mount },
      challenge: {
        kind: 'host_minted',
        fragments: [...round.pair.operands],
        evaluated: round.pair.evaluated,
        entropyBits: round.pair.entropyBits,
      },
      probe: { exchange: probeSpan, request: planesOf(probe) },
      control: {
        kind: 'observed',
        literal: {
          kind: 'host_minted',
          value: round.literal.value,
          entropyBits: BLIND_EXEC_LITERAL_ENTROPY_BITS,
        },
        exchange: controlSpan,
        request: planesOf(control),
      },
      observations: observationsOf(round.listings),
      // The watch closes at the latest listing (the host's own closing listing at settlement).
      observedUntilMs: Math.max(...round.listings.map(l => l.atMs)),
    },
  }
  return { kind: 'armed', request }
}

/**
 * Settles an armed pair through `kernel.evaluateCausalProof` (the only verdict source), via the run's KIS tap
 * (`evaluateCausalProofWithKis`): every evaluation, confirmed AND rejected, persists a replayable causal capsule.
 */
export function settleBlindExecCausal(
  core: CausalKisCore,
  arming: Extract<BlindExecCausalArming, { readonly kind: 'armed' }>,
): CausalProofFacadeResult {
  return evaluateCausalProofWithKis(core, arming.request)
}
