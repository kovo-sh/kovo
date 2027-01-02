/**
 * @kernel
 * Kernel audit W3-H2, U-17b review: a `403` on the written value is no refusal of the object. An app lets every member
 * edit every note by design, and its gateway stops long digit runs on the canonical framing alone. The own control may
 * only vouch for the canonical form with the value the refused bracket sent. Each `TP twin:` is refused over the object.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { settleAuthzEffect } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import { sealRecordedRound } from './helpers/recorded-role-round.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly hops: readonly {
    readonly id: string
    readonly who: string | null
    readonly method: string
    readonly target: string
    readonly body: string | null
    readonly contentType: string | null
    readonly status: number
    readonly json: unknown
  }[]
}
const file = './parity/corpus/r305-ka-w3h2-u17b-value-refusal-fp.json'
const { authzEffectPins: pins } = JSON.parse(
  readFileSync(new URL(file, import.meta.url), 'utf8'),
) as { readonly authzEffectPins: readonly Pin[] }
const CANARIES = [
  'kovo_tc_3e8a61d4b97f4c0295ab7c1e60d2f843',
  'kovo_tc_91be47d0c2a85f36724180ab40c97f53',
  'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a',
] as readonly string[] as readonly HostCanary[]

function confirms({ hops }: Pin): boolean {
  const exchanges = hops.map((h, i) => ({
    ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
    ...{ origin: 'https://app-a.example.test', method: h.method, path: h.target },
    ...{ status: h.status, actorPersona: h.who, actorTenant: h.who && `tenant-${h.who}` },
    actorRole: h.who && 'member',
    requestHeaders: {
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.contentType === null ? {} : { 'content-type': h.contentType }),
    },
    requestBody: h.body,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(h.json),
  }))
  const round = sealRecordedRound({ exchanges, probeId: 'probe', canaries: CANARIES })
  assert.ok(typeof round !== 'string', String(round))
  const identities = new Set(['usr_alice'])
  const built = buildAuthzEffectInput(round, { kind: 'attested', persona: 'alice', identities })
  if (built.kind !== 'input') return false
  const out = settleAuthzEffect(built.input)
  return out.kind === 'judged' && out.verdict.confirmed
}

for (const pin of pins)
  test(`${pin.side === 'tp' ? 'TP twin' : 'FP'}: ${pin.id}`, () =>
    assert.equal(confirms(pin), pin.side === 'tp'))
