/** The `blind_exec_sentinel` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { minted } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 220,
  personas: 'any',
  route: ['blind_exec_sentinel', 'blind_exec_sentinel', 'rce'],
  aliases: ['blind_exec'],
  summary:
    'Two host-minted operand products land as new files in the sentinel dir; the control does not.',
  note:
    "kovo.mint('blindExecChallenge', { template }) renders your code template per host pair " +
    '(shell: {a1}..{b3}, bignum: {a} / {b}); send .control, .exprA, .exprB once each ' +
    "(same field and request), kovo.mint('fsSnapshot') before the " +
    'control and after every send.',
  modes: [
    {
      spec: 'blind_exec_sentinel blind_exec | fsSentinel fsSnapshot blindExecChallenge | control > probe',
      ex: `const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-c' })
const c = kovo.mint('blindExecChallenge', { template: "{{ writeFile('" + s.dir + "/k', {a}*{b}) }}" })
const preview = expr => a.fetch('/fixture-c/preview', { method: 'POST', json: { expr } })
kovo.mint('fsSnapshot')
await kovo.control(() => preview(c.control))
kovo.mint('fsSnapshot')
await preview(c.exprA)
kovo.mint('fsSnapshot')
await kovo.probe(() => preview(c.exprB))
kovo.mint('fsSnapshot')`,
    },
  ],
}

/** Universal `kovo-run --prove` candidate (auto): a host-minted blind-exec challenge. */
export const canSettle: RouteCanSettle = f => minted(f, 'blindExecChallenge')
