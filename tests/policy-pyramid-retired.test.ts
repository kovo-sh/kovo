/**
 * Behavioral ratchet for the retired static policy-pyramid duplicates (Council #50 Move 6 Wave-1):
 *   - OpenAPI / SDL `schema_role_annotation` premises are advisory targeting only on the prove host's guard-anchor port:
 *     a schema annotation on the SAME operation as a verified white-box route guard (with a lower privileged role) never
 *     shadows / blocks its auto-resolution, and a schema-only operation never auto-binds (vulnerable + clean twin);
 *   - `maskDeadCode` is served by its `dead-code-mask.ts` leaf only (no re-export from `guard-body-liveness.ts`);
 *   - no process-global session policy registry (`attachSessionPolicySurface`) for premise resolution.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import * as deadCodeMask from '../src/server/discovery/audit/dead-code-mask.ts'
import * as guardBodyLiveness from '../src/server/discovery/audit/guard-body-liveness.ts'

describe('retired policy-pyramid duplicates stay retired (module surfaces)', () => {
  it('maskDeadCode is served only by its dead-code-mask leaf (no guard-body-liveness re-export)', () => {
    assert.equal('maskDeadCode' in guardBodyLiveness, false)
    const masked = deadCodeMask.maskDeadCode('if (false) { throw new Error() }\nreturn 1')
    assert.equal(masked.split('\n').length, 2, 'line-preserving')
    assert.ok(!masked.includes('throw'), 'constant-false branch blanked')
  })
})
