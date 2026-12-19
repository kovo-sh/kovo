/**
 * OB-W2A prep 7: the tenancy canary's victim-node binding with its legacy anchor binding observed (test-only spy).
 *
 * `bound-leg-spy-hooks.ts` resolves ONLY `tenancy-canary.ts`'s import of `tenancy-graph-binding.ts` to this module, so
 * the real canary runs unchanged while the legacy anchor binding it injects (`VictimNodePort.anchorBinding`) is
 * reported to `bound-leg-spy.ts` (`noteLegacyAnchor`): the legacy bound id and the innermost canary record it was
 * promoted from, so the selector spy can replay the selector standalone from that record. Every other export is the
 * real module's (`export *`); this module's own import of the real binding is never redirected.
 */
import { victimNodeBinding as realBinding } from '../../src/server/kernel/support/tenancy-graph-binding.ts'
import type { BoundNode } from '../../src/server/kernel/support/tenancy-graph-binding.ts'
import { noteLegacyAnchor } from './bound-leg-spy.ts'

export * from '../../src/server/kernel/support/tenancy-graph-binding.ts'

export const victimNodeBinding: typeof realBinding = (graph, input, c, shape, port) =>
  realBinding(graph, input, c, shape, {
    ...port,
    anchorBinding: (...args) => {
      const bound = port.anchorBinding(...args)
      const { extraIds } = bound as BoundNode & { readonly extraIds?: readonly string[] }
      noteLegacyAnchor({ id: bound.id, inner: extraIds?.[0] ?? bound.id })
      return bound
    },
  })
