/**
 * The recorded CWE-306 true positive (`r305-wru-gap1-missing-auth-read-private-note-tp`) as an editable kernel input:
 * the one confirming round the kernel's `evaluateAnonymousPrivateRead` tests break one premise at a time.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../../src/server/kernel/index.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './ep-corpus-tenancy-input.ts'

export const ANONYMOUS_READ_TP = 'r305-wru-gap1-missing-auth-read-private-note-tp'
const FILE = join(import.meta.dirname, '..', 'parity', 'corpus', `${ANONYMOUS_READ_TP}.json`)
export const ANONYMOUS_READ_CASE = JSON.parse(readFileSync(FILE, 'utf8')) as PinnedCorpusCase

/** The recorded hops: owner create, anonymous create refused, other-tenant read refused, anonymous read served. */
export type AnonymousReadHop = 'setup' | 'anon_setup' | 'tenant_b_read' | 'prb'
export type AnonymousReadEdits = Partial<Record<AnonymousReadHop, Partial<TenancyCanaryExchange>>>

/** The confirming round with each named hop edited in every arm that holds it. */
export function anonymousReadRound(edits: AnonymousReadEdits = {}): TenancyCanaryInput {
  const input = corpusTenancyInput(ANONYMOUS_READ_CASE)
  const edit = (x: TenancyCanaryExchange): TenancyCanaryExchange => ({
    ...x,
    ...edits[x.exchangeId as AnonymousReadHop],
  })
  return {
    ...input,
    victimSetupExchange: edit(input.victimSetupExchange!),
    probeExchange: edit(input.probeExchange),
    anonExchanges: (input.anonExchanges ?? []).map(edit),
    controlExchanges: (input.controlExchanges ?? []).map(edit),
    transcript: (input.transcript ?? []).map(edit),
  }
}

type Span = readonly [sent: number, done: number]
/** Host order stamps for every hop, in the recorded order unless overridden (`null` leaves a hop unstamped). */
export function stampedAnonymousRound(
  spans: Partial<Record<AnonymousReadHop, Span | null>> = {},
): TenancyCanaryInput {
  const order = {
    setup: [1, 2],
    anon_setup: [3, 4],
    tenant_b_read: [5, 6],
    prb: [7, 8],
    ...spans,
  } as const
  const edits = Object.entries(order).map(([id, s]) => [
    id,
    s ? { sentOrder: s[0], doneOrder: s[1] } : {},
  ])
  return anonymousReadRound(Object.fromEntries(edits) as AnonymousReadEdits)
}

/** The confirming round under probe id `probeId`; `leaks: false` refuses the probe. `pad` grows the served record. */
export function anonymousItemRead(probeId: string, leaks: boolean, pad = ''): TenancyCanaryInput {
  const { responseJson } = anonymousReadRound().probeExchange
  const reply = (json: unknown, status: number) => ({
    status,
    responseJson: json,
    responseBody: JSON.stringify(json),
  })
  const record = { ...(responseJson as Record<string, unknown>), ...(pad ? { pad } : {}) }
  const refused = { error: 'authentication_required' }
  return anonymousReadRound({
    setup: reply(record, 201),
    prb: { exchangeId: probeId, ...(leaks ? reply(record, 200) : reply(refused, 401)) },
  })
}
