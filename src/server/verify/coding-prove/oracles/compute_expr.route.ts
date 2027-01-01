/** The `compute_expr` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import { STORED_COMPUTE_EXPR_MODE } from '../oracle-spec-recipe-copy.ts'
import type { ModeRow, RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { minted } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 90,
  personas: 'any',
  route: ['compute_expr', 'compute_expr', 'ssti'],
  aliases: ['template_eval', 'ssti', 'cmdi', 'code_eval'],
  summary: 'A host-minted arithmetic expression runs server-side; its twin does not.',
  note:
    "No infix '*' in target syntax: kovo.mint('mathChallenge', { template }) takes the whole expression: " +
    'one {a}, one {b} slot; add operator: "+" when that syntax only adds. ' +
    'Queued job: kovo.control / kovo.probe return only the create POST response (capture the ' +
    'job id); every polling read runs inside { observe }, never in control / probe and never beside { after }.',
  modes: (
    [
      ['compute_expr_template', 'ssti', '{{', '}}'],
      ['compute_expr_eval', 'code_eval', '${', '}'],
      ['compute_expr_cmdi', 'cmdi', '{{', '}}'],
    ] as const
  )
    .map(([id, mode, openDelim, closeDelim]): ModeRow => ({
      spec: `${id} ${mode} | mathChallenge | benignControl > probe`,
      ex: `const m = kovo.mint('mathChallenge', { openDelim: '${openDelim}', closeDelim: '${closeDelim}' })
await kovo.control(() => a.fetch('/fixture-b/render', { query: { q: m.benign } }))
await kovo.probe(() => a.fetch('/fixture-b/render', { query: { q: m.expr } }))`,
      syntax: { kind: 'delimiters', openDelim, closeDelim } as const,
    }))
    .concat(STORED_COMPUTE_EXPR_MODE),
}

/** Universal `kovo-run --prove` candidate (auto): a host-minted math challenge. */
export const canSettle: RouteCanSettle = f => minted(f, 'mathChallenge')
