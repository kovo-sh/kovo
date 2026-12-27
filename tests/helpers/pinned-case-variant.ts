/**
 * Read-only twin builder over an inline tenancy-pinned corpus capsule (`loadInlineTenancyCorpus`): drop named exchanges
 * (and their `priorRunGrants` / `seq` / `hostOrder` rows) and patch the rest, so one rejecting pin yields its confirming
 * clean twin and single-hop variants without a second hand-written fixture.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './recorded-tenancy-round.ts'

type CorpusExchange = PinnedCorpusCase['exchanges'][number]
interface PinShape {
  readonly priorRunGrants: readonly string[]
  readonly seq: Readonly<Record<string, number>>
  readonly hostOrder: Readonly<Record<string, readonly number[]>>
}

/** The inline-pinned corpus case `id` (throws when it is not pinned). */
export function pinnedCase(id: string): PinnedCorpusCase {
  const c = loadInlineTenancyCorpus().find(x => x.id === id)
  if (c === undefined) throw new Error(`no inline tenancy pin ${id}`)
  return c
}

/** `c` without the exchanges in `drop`, every kept exchange passed through `patch`. */
export function variantOf(
  c: PinnedCorpusCase,
  drop: readonly string[],
  patch: (e: CorpusExchange) => CorpusExchange = e => e,
): PinnedCorpusCase {
  const pin = c.tenancyPin as PinShape
  const exchanges = c.exchanges.filter(x => !drop.includes(x.id)).map(patch)
  const kept = new Set(exchanges.map(x => x.id))
  const only = <T>(o: Readonly<Record<string, T>>) =>
    Object.fromEntries(Object.entries(o).filter(([k]) => kept.has(k)))
  return {
    ...c,
    exchanges,
    tenancyPin: {
      ...pin,
      priorRunGrants: pin.priorRunGrants.filter(x => kept.has(x)),
      seq: only(pin.seq),
      hostOrder: only(pin.hostOrder),
    },
  }
}

/** What the grant and handle vetoes say of a pinned case (the exact input `tests/kernel-parity-pin.test.ts` feeds). */
export const pinnedVerdict = (c: PinnedCorpusCase) => judgeRecordedGrants(corpusTenancyInput(c))

/** The signature the live judge gives a pinned case, as `pin-signatures` records it. */
export const pinnedLiveSignature = (c: PinnedCorpusCase): string =>
  `authz_effect/${judgeRecordedTenancy(corpusTenancyInput(c)).rejectedBy}`

/** The committed `tests/parity/pin-signatures/<id>.json` signature. */
export function pinSignature(id: string): { readonly id: string; readonly signature: string } {
  const file = join(import.meta.dirname, '..', 'parity', 'pin-signatures', `${id}.json`)
  return JSON.parse(readFileSync(file, 'utf8')) as { id: string; signature: string }
}

/** The `thirdPartyReachOf` conjunct a run-wide grant veto persisted in its evidence (`null`: none recorded). */
export function reachViaOf(v: { readonly evidence: object }): unknown {
  return (v.evidence as Readonly<Record<string, unknown>>).thirdPartyReachVia ?? null
}
