/**
 * Rung-1 (<5s, $0) guard: a single-exchange role bound to several exchanges is an `ambiguous_role_slot` gap naming the
 * role and the count. The projector builders used to judge the first exchange and drop the rest without a word.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  oracleModeContractsOf,
  roleArmOf,
  soleRoleArms,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'

let rt: SeamScanRuntime
const server = createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end('[]')
})

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-token-1' } },
      bob: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer bob-token-1' } },
    },
    fsSentinel: { kind: 'host_local_tmp', reason: 'test_loopback_colocated_target' },
  })
})

after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

/** Binds `tags` in order over the real host, one fresh request each. */
const settle = (oracle: string, mode: string | undefined, tags: readonly string[]) => {
  const script = `for (const slot of ${JSON.stringify(tags)})
  kovo.bind({ [slot]: await kovo.user('alice').fetch('/api/items') })`
  return rt.kernel.runProofScript({ oracle, script, ...(mode ? { mode } : {}) })
}

describe('roleArmOf / soleRoleArms', () => {
  const modes = oracleModeContractsOf('file_boundary', undefined)
  const arms = (...tags: string[]) =>
    tags.map((roleTag, i) => ({ roleTag, exchangeId: `ex-${i + 1}` }))

  it('reads none, one and several, across every synonym tag in host order', () => {
    assert.deepEqual(roleArmOf(arms('baseline'), modes, 'variant'), { kind: 'none' })
    const [probe] = arms('probe')
    assert.deepEqual(roleArmOf([probe!], modes, 'variant'), { kind: 'one', arm: probe })
    const both = arms('probe', 'baseline', 'variant')
    assert.deepEqual(roleArmOf(both, modes, 'variant'), {
      kind: 'several',
      tags: ['probe', 'variant'],
      arms: [both[0], both[2]],
    })
  })

  it('names every over-filled role at once, and leaves an unbound role undefined', () => {
    const read = soleRoleArms(arms('control', 'benignControl', 'variant', 'variant'), modes, [
      'baseline',
      'benignControl',
      'variant',
    ])
    assert.ok(read.kind === 'ambiguous')
    assert.match(read.why, /benignControl holds 2 exchanges \(ex-1, ex-2; bound as control, benign/)
    assert.match(read.why, /variant holds 2 exchanges \(ex-3, ex-4; bound as variant\)/)
    const sole = soleRoleArms(arms('variant'), modes, ['baseline', 'variant'])
    assert.ok(sole.kind === 'sole')
    assert.equal(sole.arms.baseline, undefined)
    assert.equal(sole.arms.variant?.exchangeId, 'ex-1')
  })
})

/** Oracle, mode, its complete single-exchange arms, the extra tag that over-fills one, and that role. */
const CASES: readonly (readonly [string, string, readonly string[], string, string])[] = [
  ['file_boundary', 'out_of_root_read', ['baseline', 'control', 'variant'], 'probe', 'variant'],
  ['file_boundary', 'out_of_root_write', ['benignControl', 'variant'], 'variant', 'variant'],
  ['file_boundary', 'archive_slip', ['benignControl', 'variant'], 'control', 'benignControl'],
  [
    'file_boundary',
    'archive_entry_traversal',
    ['upload', 'benignControl', 'variant'],
    'upload',
    'upload',
  ],
  [
    'auth_state_machine',
    'state_transition',
    ['baseline', 'control', 'probe', 'afterRead'],
    'transition',
    'probe',
  ],
  ['field_scope_rls', 'differential_mask', ['baseline', 'probe'], 'control', 'baseline'],
  ['field_scope_rls', 'membership', ['b0', 't1', 'f1', 'f2', 't2', 'b1'], 't1', 't1'],
]

describe('projector builders refuse an over-filled role slot', () => {
  for (const [oracle, mode, tags, extra, role] of CASES)
    it(`${oracle} ${mode}: a second ${role} (${extra}) is ambiguous; one of each is not`, async () => {
      const out = await settle(oracle, mode, [...tags, extra])
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'ambiguous_role_slot', JSON.stringify(out))
      assert.match(out.hint ?? '', new RegExp(`${role} holds 2 exchanges`))
      const single = await settle(oracle, mode, tags)
      assert.notEqual(single.reasonCode, 'ambiguous_role_slot', JSON.stringify(single))
    })

  const signedUrl = (tags: readonly string[]) => settle('signed_url_upload_policy', undefined, tags)
  it('signed_url_upload_policy: a second mint probe is ambiguous; one is not', async () => {
    const out = await signedUrl(['probe', 'probe'])
    assert.equal(out.reasonCode, 'ambiguous_role_slot', JSON.stringify(out))
    assert.notEqual((await signedUrl(['probe'])).reasonCode, 'ambiguous_role_slot')
  })

  const headerContract = (mode: string, tags: readonly string[]) => {
    const mint = mode === 'open_redirect' ? 'redirectCanary' : 'corsCanaryOrigin'
    const script = `kovo.mint('${mint}')
for (const slot of ${JSON.stringify(tags)})
  kovo.bind({ [slot]: await kovo.user(slot === 'variant' ? 'alice' : 'anonymous').fetch('/api/items') })`
    return rt.kernel.runProofScript({ oracle: 'header_contract', mode, script })
  }
  for (const [mode, tags] of [
    ['cors_credentialed_read', ['variant', 'variant', 'control']],
    ['cors_credentialed_read', ['variant', 'control', 'control']],
    ['open_redirect', ['variant', 'control', 'control']],
  ] as const)
    it(`header_contract ${mode}: ${tags.join(' + ')} is ambiguous`, async () => {
      const out = await headerContract(mode, tags)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'ambiguous_role_slot', JSON.stringify(out))
    })

  it('header_contract: one arm each, or an open_redirect variant resent under its tag, reaches the kernel', async () => {
    for (const [mode, tags] of [
      ['cors_credentialed_read', ['variant', 'control']],
      ['open_redirect', ['variant', 'variant', 'control']],
    ] as const) {
      const out = await headerContract(mode, tags)
      // The kernel's own reading of the pair (its arms carry no canary), no host gap.
      assert.match(out.hint ?? '', /^Header contract not proven/, JSON.stringify(out))
    }
  })

  it('an afterRead series of file_boundary is no single slot', async () => {
    const tags = ['baseline', 'benignControl', 'afterRead', 'variant', 'afterRead']
    const out = await settle('file_boundary', 'out_of_root_read', tags)
    assert.equal(out.reasonCode, 'missing_fs_sentinel', JSON.stringify(out))
  })

  it('an auth round without a mode is still multi-step when its afterRead is over-filled', async () => {
    const out = await settle('auth_state_machine', undefined, [
      ...['control', 'probe'],
      ...['afterRead', 'afterRead'],
    ])
    assert.equal(out.reasonCode, 'ambiguous_role_slot', JSON.stringify(out))
  })

  it('the code is inconclusive, never a refutation', () => {
    assert.equal(classifyKernelRejectCode('ambiguous_role_slot'), 'inconclusive')
  })
})
