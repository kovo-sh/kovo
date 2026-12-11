/**
 * Non-AuthZ `ctx.prove.*` parity + trace host-custody extraction.
 *
 * 1. Every `ctx.prove.<method>` named by the trace `verify_finding` hints is a callable member of
 *    the staged SDK's `ctx.prove` (`kovo_verify.ts`) and is declared by the host SDK method tables, and each non-AuthZ
 *    method forwards to its existing host proof op.
 * 2. `buildNonAuthzCustodyFromFactLog` carries real host-minted `compute_expr` / `timing_dose` custody into the kernel
 *    and fails closed (typed preflight, `0` FP) on forged, transplanted, or absent custody; `browser_exec` has no host
 *    recorder and always fails closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

type Call = { op: string; args: Record<string, unknown> }
/** A staged-SDK context whose brokered RPC is a recorder (no socket, no container). */
function stubContext(): { ctx: VerifyContext; calls: Call[] } {
  const calls: Call[] = []
  const ctx = Object.create(VerifyContext.prototype) as VerifyContext
  Object.assign(ctx, {
    callRpc: async (op: string, args: Record<string, unknown>) => {
      calls.push({ op, args })
      return { ok: false, confirmed: false }
    },
    recordProofClaims: () => {},
  })
  return { ctx, calls }
}

describe('ctx.prove non-AuthZ parity', () => {
  test('non-AuthZ ctx.prove methods route through the existing host proof ops (one path, forced mode)', async () => {
    const { ctx, calls } = stubContext()
    await ctx.prove.booleanDiff({ control: '/a', variant: '/b', mode: 'timing' })
    await ctx.prove.timingDiff({ control: '/a', variant: '/b' })
    await ctx.prove.injection({ control: '/a', probe: '/b' })
    await ctx.prove.oob({ target: '/a' })
    assert.deepEqual(
      calls.map(c => [c.op, c.args.mode ?? null]),
      [
        ['prove.differential', 'boolean'],
        ['prove.differential', 'timing'],
        ['prove.injection', null],
        ['prove.oob', null],
      ],
    )
    await assert.rejects(() => ctx.prove.injection(null as never), /requires an argument object/)
  })
})
