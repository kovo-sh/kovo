/**
 * Rung-1 (<5s, real loopback wire, untouched kernel): a tenancy read whose ONLY victim binding is an `adoptRecordedValue`-ed
 * bare digit id (no seed mint) settles host-side as the inconclusive `missing_victim_canary` naming the refusing rule
 * (`numeric_id_ineligible`), the id's masked shape and the anchor step — never a refuting `baseline_id_invalid`. A
 * kernel-eligible adopted id still reaches the kernel (the precheck never shadows a valid baseline).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { isValidBaselineObjectId } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import {
  adoptedBaselineIneligibleHint,
  ineligibleBaselineIdFacts,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
  org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
}

/** Every item read answers 200 to any session: the kernel alone decides; the host never refutes. */
const itemsApp =
  (id: string) =>
  (req: IncomingMessage, res: ServerResponse): void => {
    req.resume()
    req.on('end', () => {
      const json = { id, name: 'owner-item' }
      res.writeHead(req.method === 'POST' ? 201 : 200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(json))
    })
  }

async function proveAdoptOnly(t: TestContext, id: string) {
  const listener = await listenDisposable(t, itemsApp(id))
  const rt = await createSeamScanRuntime({ target: listener.origin, personas: PERSONAS })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const r = await kovo.setup(() => kovo.user('org_a').fetch('/items', { method: 'POST', json: { name: 'owner-item' } }))
      kovo.bind({ victimSetup: r })
      const id = (await r.json()).id
      await kovo.probe(() => kovo.user('org_b').fetch('/items/' + id))
    `,
  })
}

describe('adopt-only baseline id ineligibility precheck', () => {
  it('a bare digit id is never fed as a firstSight baseline: inconclusive, not baseline_id_invalid', async t => {
    const out = await proveAdoptOnly(t, '15')
    const text = JSON.stringify(out)
    assert.equal(out.confirmed, false, text)
    assert.equal(out.reasonCode, 'missing_host_victim_canary', text)
    assert.doesNotMatch(String(out.reasonCode), /baseline_id_invalid/)
  })

  it('a kernel-eligible firstSight-bound id is never shadowed by the precheck', async t => {
    const id = 'c7f3a91e-4b2d-4e8a-9f10-2d6b8e5a7c34'
    assert.equal(isValidBaselineObjectId(id), true)
    const text = JSON.stringify(await proveAdoptOnly(t, id))
    assert.doesNotMatch(text, /adopted_baseline_id_ineligible/)
  })

  it('facts mask the id value and name the refusing rule', () => {
    assert.deepEqual(ineligibleBaselineIdFacts('15'), {
      shape: 'digits(2)',
      rule: 'numeric_id_ineligible',
    })
    assert.deepEqual(ineligibleBaselineIdFacts('aaaaaaaa'), {
      shape: 'string(8)',
      rule: 'low_entropy_id_ineligible',
    })
    const hint = adoptedBaselineIneligibleHint('4242', '#3 org_a')
    assert.doesNotMatch(hint, /4242/)
    assert.match(hint, /digits\(4\), from #3 org_a\) is numeric_id_ineligible/)
  })
})
