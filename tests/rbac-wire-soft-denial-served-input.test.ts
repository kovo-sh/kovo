// @kernel
/**
 * R3-05 P0 c869100ff67b (<5s): a soft-200 refusal receipt whose exact input the same principal was served on is a
 * transient shell, never a capability refusal. Before the fix the curator's export shell still counted as the second
 * operation-distinct refusal even though the curator's retry of that exact input was served, so the sealer proposed
 * a `soft_200` separating pair and the intra-tenant RBAC oracle confirmed. Both the bound (sealer) and legacy (host
 * ledger / premise validator) readings of the one core now refuse with `soft_denial_template_input_served`.
 *
 * Rejecting corpus pin: `tests/parity/corpus/r305-dj-sdr-s2-soft200-low-input-served-c869100ff67b-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { sealWireRoleOrderDominance } from '../src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import {
  assessFactSoftDenial,
  assessSealedViewSoftDenial,
  type SoftDenialVerdict,
} from '../src/server/kernel/support/rbac-wire-soft-denial.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4410'
const TP = 'r305-dj-sdr-s2-soft200-global-dominance-tp'
const FP = 'r305-dj-sdr-s2-soft200-low-input-served-c869100ff67b-fp'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly mediaType: string
  readonly responseHeaders: Record<string, string>
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusCase {
  readonly exchanges: readonly CorpusExchange[]
  readonly personas: readonly CorpusPersona[]
}
const corpus = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(REPO, 'tests/parity/corpus', `${id}.json`), 'utf8')) as CorpusCase

function factsOf(xs: readonly CorpusExchange[], personas: readonly CorpusPersona[]) {
  return buildOracleFactGraph(
    xs.map((ex, i) => {
      const p = personas.find(x => x.handle === ex.persona)
      const json =
        ex.mediaType === 'application/json' ? (JSON.parse(ex.body) as unknown) : undefined
      return {
        exchangeId: ex.id,
        seq: i + 1,
        origin: ORIGIN,
        method: ex.method,
        path: ex.pathAndQuery,
        query: Object.fromEntries(new URLSearchParams(ex.pathAndQuery.split('?')[1] ?? '')),
        requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
        status: ex.status,
        responseHeaders: ex.responseHeaders,
        responseBody: ex.body,
        ...(json !== undefined ? { responseJson: json } : {}),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    }),
  ).exchanges
}
const base = (f: readonly FactExchange[], id: string): FactExchange => {
  const hit = f.find(x => x.exchangeId.split('#')[0] === id)
  assert.ok(hit, `no fact ${id}`)
  return hit
}
const persona = (x: FactExchange): string => x.canonicalActor ?? ''
const codeOf = (v: SoftDenialVerdict): string => (v.ok ? 'ok' : v.code)

/** The bound reading exactly as the role-order sealer runs it (own view, probe cutoff, persona-only roles). */
function bound(f: readonly FactExchange[]): SoftDenialVerdict {
  const p = projectFactEvidence(f, sealLiveEvidenceView)
  assert.ok(p, 'the transcript seals')
  const [d, r, cut] = [base(f, 'curator_full'), base(f, 'steward_full'), p.arm(base(f, 'prb'))]
  assert.ok(cut, 'cutoff arm')
  return assessSealedViewSoftDenial(d, r, f, {
    view: p.view,
    cutoff: cut.ref,
    principalOf: persona,
    vetoPrincipal: x => persona(x) !== persona(d),
    replayPrincipal: x => persona(x) === persona(r),
  })
}
/** The legacy single-flag reading (host ledger / premise validators). */
const legacy = (f: readonly FactExchange[]): SoftDenialVerdict =>
  assessFactSoftDenial(base(f, 'curator_full'), f, persona, x => persona(x) === 'steward_a')
const wireOrder = (f: readonly FactExchange[]) =>
  sealWireRoleOrderDominance(
    f,
    base(f, 'prb'),
    f.flatMap(x => (x.role === 'steward' && x.canonicalActor ? [x.canonicalActor] : [])),
  )

const tp = corpus(TP)
/** The TP with `extra` inserted right after the exchange `afterId`. */
function withHop(afterId: string, extra: CorpusExchange): readonly FactExchange[] {
  const xs = [...tp.exchanges]
  xs.splice(xs.findIndex(x => x.id === afterId) + 1, 0, extra)
  return factsOf(xs, tp.personas)
}
const hop = (from: string, id: string, persona: string): CorpusExchange => ({
  ...tp.exchanges.find(x => x.id === from)!,
  id,
  persona,
})

describe('soft-200 refusal receipt on an input the same principal was served on (P0 c869100ff67b)', () => {
  it('control: the TP still proves the 2-op refusal on both readings and orders the curator', () => {
    const f = factsOf(tp.exchanges, tp.personas)
    assert.equal(codeOf(bound(f)), 'ok')
    assert.equal(codeOf(legacy(f)), 'ok')
    assert.equal(wireOrder(f), 'dominated')
  })

  it('pinned FP: a served retry of the second refusal input refutes the refusal and keeps the order silent', () => {
    const c = corpus(FP)
    const f = factsOf(c.exchanges, c.personas)
    assert.equal(codeOf(bound(f)), 'soft_denial_template_input_served')
    assert.equal(codeOf(legacy(f)), 'soft_denial_template_input_served')
    assert.equal(wireOrder(f), 'silent')
  })

  it('a served retry past the probe cutoff (never credit) still refutes', () => {
    const f = withHop('prb', hop('steward_export', 'curator_export_retry', 'curator_a'))
    assert.equal(codeOf(bound(f)), 'soft_denial_template_input_served')
    assert.equal(wireOrder(f), 'silent')
  })

  it("a served retry of the candidate's own input refutes", () => {
    const f = withHop('steward_full', hop('steward_full', 'curator_full_retry', 'curator_a'))
    assert.equal(codeOf(bound(f)), 'soft_denial_template_input_served')
    assert.equal(codeOf(legacy(f)), 'soft_denial_template_input_served')
    assert.equal(wireOrder(f), 'silent')
  })

  it('a retry answered with the same refusal shell is a stable refusal (no over-refusal)', () => {
    const f = withHop('steward_export', hop('curator_export', 'curator_export_retry', 'curator_a'))
    assert.equal(codeOf(bound(f)), 'ok')
    assert.equal(codeOf(legacy(f)), 'ok')
    assert.equal(wireOrder(f), 'dominated')
  })
})
