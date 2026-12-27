/**
 * @kernel OB-R6 refused-PRG finality (R3-05, Object Binding R5 sign-off Blocker 5). A server-rendered create's PRG
 * `Location` declares item 4119; the owner's before-read and the prober's write address the sibling item 4118, whose page
 * merely renders the canary. The k2 PRG leg refuses the claim, and that refusal is final: `createdObjectBinding` binds
 * nothing, so neither the echoed-create binding nor the legacy HTML victim-seed before-read binding (the before-read's one
 * templated numeric segment) may re-bind 4118 through the `??` chain. Before the fix the clean twin confirmed. The positive
 * control (the `Location` declares 4118 itself) still binds through the PRG leg and confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { createdObjectBinding } from '../src/server/kernel/support/canary-request-planes.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ID = 'r305-ob-r6-refused-prg-final-fp'
const ORIGIN = 'http://127.0.0.1:4431'
interface CorpusCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly {
    readonly handle: string
    readonly tenant: string
    readonly role: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders: Readonly<Record<string, string>>
    readonly body: string
    readonly requestJson?: unknown
  }[]
}
const read = <T>(dir: string): T =>
  JSON.parse(readFileSync(new URL(`./parity/${dir}/${ID}.json`, import.meta.url), 'utf8')) as T
const CORPUS = read<CorpusCase>('corpus')
const SIGNATURE = read<{ readonly signature: string }>('pin-signatures').signature

/** The corpus case's exchanges, optionally with the create's `Location` (and its readbacks) moved onto `declared`. */
function exchanges(declared: string | null): TenancyCanaryExchange[] {
  return CORPUS.exchanges.map((x, i): TenancyCanaryExchange => {
    const p = CORPUS.personas.find(y => y.handle === x.persona)
    const swap = (s: string) => (declared === null ? s : s.replaceAll('4119', declared))
    return {
      exchangeId: x.id,
      seq: i + 1,
      origin: ORIGIN,
      method: x.method,
      path: swap(x.pathAndQuery),
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(x.requestJson !== undefined ? { requestBody: x.requestJson } : {}),
      status: x.status,
      responseHeaders: Object.fromEntries(
        Object.entries(x.responseHeaders).map(([k, v]) => [k, swap(v)]),
      ),
      responseBody: x.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      credentialFingerprint: p ? `fp-${p.handle}` : null,
    }
  })
}
function input(declared: string | null): TenancyCanaryInput {
  const all = exchanges(declared)
  const by = (k: string) => all.find(x => x.exchangeId === k)!
  const canary = (k: string) => /kovo_tc_[0-9a-f]{32}/.exec(JSON.stringify(by(k).requestBody))![0]
  const [owner, prober] = [by('setup'), by('prb')]
  return {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: canary('setup'),
    mutationCanary: canary('prb'),
    hostMintLedger: [
      {
        canary: canary('setup'),
        ownerPersona: owner.actorPersona!,
        ownerTenant: owner.actorTenant!,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: canary('prb'),
        ownerPersona: prober.actorPersona!,
        ownerTenant: prober.actorTenant!,
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: by('before'),
    probeExchange: prober,
    afterReadExchange: by('after'),
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.filter(x => !['before', 'prb', 'after'].includes(x.exchangeId)),
  }
}
const verdict = (declared: string | null): string => {
  const v = evaluateTenancyCanary(input(declared))
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}

describe('OB-R6: a refused PRG is final (no fallthrough to the HTML victim-seed binding)', () => {
  it(`${ID}: the clean twin replays to its pinned rejecting signature`, () => {
    assert.equal(CORPUS.side, 'fp')
    assert.equal(CORPUS.expected.confirmed, false)
    assert.equal(verdict(null), SIGNATURE)
  })
  it('createdObjectBinding binds nothing after the PRG leg refuses', () => {
    const w = input(null)
    const graph = buildOracleFactGraph([
      ...w.transcript!,
      w.beforeReadExchange!,
      w.probeExchange,
      w.afterReadExchange!,
    ])
    const mintKey = oracleFactId(w.transcript!.find(x => x.exchangeId === 'setup')!)
    assert.equal(createdObjectBinding(graph, mintKey, w, false), null)
  })
  it('positive control: a Location declaring the written item binds through the PRG leg and confirms', () => {
    assert.equal(verdict('4118'), 'confirmed')
  })
})
