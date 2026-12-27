/**
 * P28-H3 (Rung 1, <1s, `$0`): the slim `/kovo-shared/kovo.d.ts` index names every canonical oracle.
 * `renderSlimKovoSdkDts()` carries one `KovoCanonicalOracle` index line listing every `describeOracles()` canonical name
 * (`exported_artifact_download` included) and stays within the 6144-byte slim-index envelope. (The phase blocks' own
 * strict option keys are pinned in `psdk2-w1-blocks-m2-prereq.test.ts`.)
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { renderSlimKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'

describe('P28-H3 slim kovo.d.ts canonical oracle index', () => {
  const slim = renderSlimKovoSdkDts()

  it('lists every canonical oracle on one KovoCanonicalOracle line within 6144 bytes', () => {
    assert.ok(Buffer.byteLength(slim) <= 6144, `slim kovo.d.ts is ${Buffer.byteLength(slim)} bytes`)
    const line = slim.split('\n').find(l => l.includes('`KovoCanonicalOracle`'))
    assert.ok(line !== undefined, 'slim kovo.d.ts has no KovoCanonicalOracle index line')
    const canonical = describeOracles().map(r => r.canonical)
    assert.ok(canonical.includes('exported_artifact_download'))
    for (const name of canonical)
      assert.ok(line.includes(name), `${name} missing from the index line`)
  })
})
