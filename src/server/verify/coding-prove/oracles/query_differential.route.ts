/** The `query_differential` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { unwitnessed, minted } from '../prove-sealed-round-facts.ts'

const BOOLEAN_EX = `const m = kovo.mint('booleanPair', { baseValue: '42' })
const search = id => a.fetch('/fixture-b/search', { query: { id } })
await kovo.control('baseline', () => search(m.base))
await kovo.control('trueArm', () => search(m.trueArm))
await kovo.control('falseArm', () => search(m.falseArm))`

export const spec: RouteRow = {
  isolation: { kind: 'origin_bound' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 80,
  personas: 'any',
  route: ['query_differential', 'query_differential', 'sqli'],
  aliases: [
    'boolean',
    'sqli_boolean',
    'sqli_error',
    'nosqli',
    'sqli',
    'sql_injection',
    'sql_boolean',
    'sql_boolean_diff',
    'boolean_sqli',
    'boolean_differential',
    'sqli_status',
    'sql_status',
    'sql_status_diff',
    'status_sqli',
    'status_boolean',
  ],
  summary: 'Host-minted boolean arms flip the response; the benign baseline stays stable.',
  modes: [
    ...(['numeric', 'single_quote', 'double_quote'] as const).map(style => ({
      spec: `query_differential_${style} sqli_boolean | booleanPair | baseline trueArm falseArm`,
      ex: BOOLEAN_EX.replace("'42' }", `'42', style: '${style}' }`),
      syntax: { kind: 'boolean_style', booleanStyle: style } as const,
    })),
    ...(
      [
        ['query_differential_error', 'sqli_error'],
        ['query_differential_nosqli', 'nosqli'],
      ] as const
    ).map(([id, mode]) => ({
      spec: `${id} ${mode} | booleanPair | baseline trueArm falseArm`,
      ex: BOOLEAN_EX,
    })),
  ],
}

/** Universal `kovo-run --prove` candidate (auto): a host-minted boolean pair / operands. */
export const canSettle: RouteCanSettle = f =>
  unwitnessed(f) && minted(f, 'booleanPair', 'booleanOperands')
