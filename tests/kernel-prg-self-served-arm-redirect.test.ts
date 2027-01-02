/**
 * @kernel
 * KRN-2 review (R3-05): a redirect may stand in for the prober's own control of a write, never for the self-served arm that
 * proves the refused canonical form works for the prober. The corpus rounds replay the production projector and scope core.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { verifyScopeProof } from '../src/server/kernel/authz/scope-proof-core.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import { sealRecordedRound } from './helpers/recorded-role-round.ts'

interface Hop {
  readonly id: string
  readonly who: 'mia' | 'olga' | null
  readonly method: string
  readonly target: string
  readonly type: string | null
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly location: string | null
}
interface Round {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly confirmed: boolean
  readonly hops: readonly Hop[]
}

const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary

const headersOf = ({ location }: Hop): Readonly<Record<string, string>> =>
  location === null ? { 'content-type': 'application/json' } : { location }

function judge(hops: readonly Hop[]): string {
  const exchanges = hops.map((h, i) => ({
    ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
    ...{ origin: 'https://app-a.example.test', method: h.method, path: h.target },
    ...{ actorPersona: h.who, actorTenant: h.who && `tenant-${h.who}` },
    actorRole: h.who && 'member',
    requestHeaders: {
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.type === null ? {} : { 'content-type': h.type }),
    },
    ...{ requestBody: h.body, status: h.status },
    responseHeaders: headersOf(h),
    responseBody: h.json === null ? '' : JSON.stringify(h.json),
  }))
  const round = sealRecordedRound({ exchanges, probeId: 'probe', canaries: [WRITTEN, ANON] })
  if (typeof round === 'string') throw new Error(round)
  const identities = new Set(['usr_mia'])
  const built = buildAuthzEffectInput(round, { kind: 'attested', persona: 'mia', identities })
  return built.kind === 'input' ? verifyScopeProof(built.input).kind : built.kind
}

const CORPUS = [
  './parity/corpus/r305-krn2-prg-self-served-arm-redirect-fp.json',
  './parity/corpus/r305-krn2-prg-own-control-bounce-or-grant-fp.json',
]
const ROUNDS = CORPUS.flatMap(file => {
  const text = readFileSync(new URL(file, import.meta.url), 'utf8')
  return (JSON.parse(text) as { readonly prgArmRounds: readonly Round[] }).prgArmRounds
})

describe('a redirect in the arms of a write round', () => {
  for (const { id, side, confirmed, hops } of ROUNDS)
    test(`${side.toUpperCase()}: ${id}`, () => {
      assert.equal(judge(hops) === 'confirmed', confirmed)
      assert.equal(side === 'tp', confirmed)
    })
})
