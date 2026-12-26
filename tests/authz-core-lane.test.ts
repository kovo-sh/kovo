/**
 * A tenancy round whose disproving read got no answer (`refuter_unsent`) reaches no AuthZ core: the claim stays unjudged,
 * so no core confirms it and none renames it to a verdict. Production in-process seam on attested forks, no internal
 * mocks; `authz-core-projectors-loopback.test.ts` holds the same rounds with every refuter answered.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

describe('an unjudged tenancy round on an attested fork', () => {
  const round = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }
  const unsent = 'coding_prove.causal_arm.tenancy.refuter_unsent'

  for (const [name, refused, guard] of [
    ['a prober never refused is no open policy', false, 'none'],
    ['a bypassed refusal is no confirmation', true, 'raw_path'],
  ] as const) {
    test(`${name} while the prober listing is down`, async () => {
      const script = crossScript(refused)
      const down = await proveOnForks({ ...round, script, guard, listing: 'unavailable' })
      assert.ok((down.counters[unsent] ?? 0) > 0, down.why)
      assert.equal(down.out.confirmed, false, down.why)
      assert.equal(down.out.reasonCode, 'refuter_unsent', down.why)
    })

    test(`the same round with its listing answered reaches the core (${guard})`, async () => {
      const { out, counters, why } = await proveOnForks({
        ...round,
        script: crossScript(refused),
        guard,
      })
      assert.equal(counters[unsent], undefined, why)
      assert.equal(out.confirmed, refused, why)
      if (!refused) assert.equal(out.reasonCode, 'effect_policy_open', why)
    })
  }
})
