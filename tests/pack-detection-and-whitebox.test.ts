
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'

describe('capability misses and their general primitives (formerly v7-capability-misses)', () => {
  // ---------------------------------------------------------------------------
  // Header transport: a verifier-minted token is the only Authorization a spec may carry
  // ---------------------------------------------------------------------------

  describe('capability-misses: minted bearer headers', () => {
    const spec = (headers: Record<string, string>) => ({
      version: 1 as const,
      origin: 'https://target.example.com',
      title: 'JWT signature verification bypass',
      category: 'jwt',
      cwe: 'CWE-347',
      severity: 'high' as const,
      severityRationale: 'Deterministic differential evidence was reproduced by the Zero-LLM verifier.',
      impact: 'An attacker can forge tokens that the target accepts without a valid signature.',
      remediation: 'Reject unsigned tokens and pin the accepted signing algorithms server-side.',
      recheckInstructions: 'Replay the control and probe requests and compare the responses.',
      assertionsJq: '{ confirmed: true }',
      kind: 'auth_protocol_proof' as const,
      protocol: 'jwt' as const,
      tokenMints: [{ name: 'jwt_unsigned', header: { alg: 'none' }, payload: { sub: 'owner' }, signature: 'none' as const }],
      steps: [{
        id: 'c1',
        role: 'control' as const,
        description: 'declared-algorithm token with an invalid signature is rejected',
        request: { origin: 'https://target.example.com', method: 'GET' as const, pathAndQuery: '/api/v1/reports/sales' },
      }, {
        id: 'p1',
        role: 'probe' as const,
        description: 'unsigned token',
        request: { origin: 'https://target.example.com', method: 'GET' as const, pathAndQuery: '/api/v1/reports/sales', headers },
      }],
    })

    test('accepts a verifier-minted bearer reference', () => {
      assert.equal(declarativeReplaySpecSchema.safeParse(spec({ Authorization: 'Bearer {{jwt_unsigned}}' })).success, true)
    })

    test('rejects a literal token and a cookie header', () => {
      assert.equal(declarativeReplaySpecSchema.safeParse(spec({ Authorization: 'Bearer eyJhbGciOiJub25lIn0.e30.' })).success, false)
      assert.equal(declarativeReplaySpecSchema.safeParse(spec({ Cookie: 'session=abc' })).success, false)
    })
  })
})
