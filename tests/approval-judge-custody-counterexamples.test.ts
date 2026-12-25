/**
 * Rung-1 counterexamples for Tier-3 Safety Judge prompt custody and the monotone approval judge.
 *
 * - Capture-time redaction: the FULL body / path is redacted before the registered preview slice, so a
 *   secret straddling a preview boundary leaks zero prefix bytes into the Judge prompt.
 * - Credential headers never reach the Judge by value, independent of the secret-needle set.
 * - A Judge `escalate_human` is honored verbatim (never rewritten to `approve`).
 * - Mutating routes once caught by English path regexes still reach the Judge or a human: removing the
 *   regexes cannot widen auto-approval because only safe methods / verified read-only requests fast-path.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateTier3Approval } from '../src/server/boundary/transport/approval-judge.ts'
import type { Tier3ApprovalInput } from '../src/server/boundary/transport/approval-judge.ts'
import {
  APPROVAL_JUDGE_BODY_PREVIEW_MAX_CHARS,
  APPROVAL_JUDGE_PATH_PREVIEW_MAX_CHARS,
} from '../src/server/run-safety-budgets.ts'

const ORIGIN = requireCanonicalOrigin('https://app.example.com')
const SECRET = 'Zq81vWm3NcTx47PdLsYe90Kj'
const SECRETS = [{ value: SECRET, placeholder: '[REDACTED:probe_key]' }] as const

function capturingJudge(verdict: Record<string, unknown>) {
  const prompts: string[] = []
  const llmCall: NonNullable<Tier3ApprovalInput['llmCall']> = async ({ userPrompt }) => {
    prompts.push(userPrompt)
    return JSON.stringify(verdict)
  }
  return { prompts, llmCall }
}

function assertNoSecretPrefix(text: string, label: string): void {
  // Every secret prefix of >= 2 chars is absent (the filler / JSON keys never contain these bigrams).
  for (let k = 2; k <= SECRET.length; k += 1) {
    assert.ok(!text.includes(SECRET.slice(0, k)), `${label}: leaked ${k}-char secret prefix`)
  }
}

describe('Safety Judge prompt custody (capture-time redaction)', () => {
  test('a secret straddling the body preview cap leaks zero prefix bytes', async () => {
    const offset = APPROVAL_JUDGE_BODY_PREVIEW_MAX_CHARS - 6
    const body = `${'.'.repeat(offset)}${SECRET}${'.'.repeat(400)}`
    const { prompts, llmCall } = capturingJudge({
      decision: 'escalate_human',
      riskLevel: 'low',
      reason: 'r',
    })
    await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/notes',
      personaHandle: 'user_a',
      bodyPreview: body,
      secrets: SECRETS,
      offline: false,
      llmCall,
    })
    assert.equal(prompts.length, 1)
    const prompt = JSON.parse(prompts[0]!) as Record<string, unknown>
    assertNoSecretPrefix(prompts[0]!, 'body@cap')
    assert.equal(String(prompt.bodyPreview).length, APPROVAL_JUDGE_BODY_PREVIEW_MAX_CHARS)
    assert.equal(
      prompt.bodyPreviewTruncated,
      true,
      'over-cap body is flagged, never silently clipped',
    )
    assert.equal(typeof prompt.bodyChars, 'number')
  })

  test('a secret straddling the path preview cap leaks zero prefix bytes', async () => {
    const prefix = `/api/items?pad=${'p'.repeat(APPROVAL_JUDGE_PATH_PREVIEW_MAX_CHARS - 20)}&k=`
    const { prompts, llmCall } = capturingJudge({
      decision: 'escalate_human',
      riskLevel: 'low',
      reason: 'r',
    })
    await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: `${prefix}${SECRET}&tail=${'t'.repeat(64)}`,
      personaHandle: 'user_a',
      bodyPreview: '{"v":1}',
      secrets: SECRETS,
      offline: false,
      llmCall,
    })
    assert.equal(prompts.length, 1)
    assertNoSecretPrefix(prompts[0]!, 'path@cap')
    const prompt = JSON.parse(prompts[0]!) as Record<string, unknown>
    assert.equal(prompt.pathTruncated, true)
  })

  test('credential header values never reach the Judge, even with an empty needle set', async () => {
    const values = [
      'Bearer hdr-auth-7f3a9c',
      'sid=hdr-cookie-2b8e4d',
      'hdr-apikey-5c1f0a',
      'hdr-custom-9d2e6b',
    ]
    const { prompts, llmCall } = capturingJudge({
      decision: 'escalate_human',
      riskLevel: 'low',
      reason: 'r',
    })
    await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/notes',
      personaHandle: 'user_a',
      bodyPreview: '{"v":1}',
      headers: {
        Authorization: values[0]!,
        Cookie: values[1]!,
        'X-API-Key': values[2]!,
        'X-Tenant-Session-Blob': values[3]!,
        'Content-Type': 'application/json',
      },
      offline: false,
      llmCall,
    })
    assert.equal(prompts.length, 1)
    for (const value of values) {
      assert.ok(
        !prompts[0]!.includes(value.slice(-6)),
        `header value leaked: ${value.slice(0, 8)}…`,
      )
    }
    const prompt = JSON.parse(prompts[0]!) as {
      headers: Record<string, string>
      valueOmittedHeaderNames: string[]
    }
    assert.deepEqual(prompt.headers, { 'content-type': 'application/json' })
    assert.deepEqual([...prompt.valueOmittedHeaderNames].sort(), [
      'authorization',
      'cookie',
      'x-api-key',
      'x-tenant-session-blob',
    ])
  })
})

describe('Monotone approval judge', () => {
  test('a low-risk Judge escalate_human on POST /disbursements stays escalate_human', async () => {
    const { prompts, llmCall } = capturingJudge({
      decision: 'escalate_human',
      riskLevel: 'low',
      reason: 'Moves funds.',
    })
    const res = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/disbursements',
      personaHandle: 'user_a',
      bodyPreview: '{"amount":1}',
      offline: false,
      llmCall,
    })
    assert.equal(prompts.length, 1)
    assert.equal(
      res.hostFloor,
      'low',
      'no path vocabulary lifts this floor; the Judge verdict alone decides',
    )
    assert.equal(res.decision, 'escalate_human')
    assert.equal(res.decidedBy, 'operator')
    assert.equal(res.originalJudgeDecision, 'escalate_human')
    assert.equal(res.stage, 'safety_judge')
  })

  test('routes formerly caught by path regexes still reach the Judge or a human', async () => {
    const paths = ['/billing', '/roles', '/github', '/delete', '/webhooks', '/tokens']
    const shapes: Array<Pick<Tier3ApprovalInput, 'method' | 'personaHandle' | 'bodyPreview'>> = [
      { method: 'POST', personaHandle: 'user_a', bodyPreview: '{"v":1}' },
      { method: 'POST', personaHandle: null, bodyPreview: '' },
      { method: 'PATCH', personaHandle: null, bodyPreview: '{}' },
      { method: 'PUT', personaHandle: 'user_a', bodyPreview: '{"v":1}' },
    ]
    for (const pathAndQuery of paths) {
      for (const shape of shapes) {
        const label = `${shape.method} ${pathAndQuery} persona=${shape.personaHandle ?? 'none'}`
        const { prompts, llmCall } = capturingJudge({
          decision: 'escalate_human',
          riskLevel: 'low',
          reason: 'r',
        })
        const res = await evaluateTier3Approval({
          policy: 'auto_review',
          origin: ORIGIN,
          pathAndQuery,
          ...shape,
          offline: false,
          llmCall,
        })
        assert.notEqual(res.decision, 'approve', `${label}: must not auto-approve`)
        assert.ok(
          res.stage === 'safety_judge' || res.stage === 'hard_escalation',
          `${label}: reached ${res.stage}`,
        )
        if (res.stage === 'safety_judge')
          assert.equal(prompts.length, 1, `${label}: Judge consulted`)

        const offline = await evaluateTier3Approval({
          policy: 'auto_review',
          origin: ORIGIN,
          pathAndQuery,
          ...shape,
          offline: true,
        })
        assert.equal(offline.decision, 'escalate_human', `${label}: offline escalates`)
      }
    }
  })

  test('deterministic auto-approval is limited to safe methods and verified read-only requests', async () => {
    const llmCall: Tier3ApprovalInput['llmCall'] = async () =>
      JSON.stringify({ decision: 'escalate_human', riskLevel: 'low', reason: 'r' })
    for (const method of ['POST', 'PUT', 'PATCH']) {
      for (const pathAndQuery of ['/api/search', '/auth/login', '/v1/chat/completions', '/api/x']) {
        const res = await evaluateTier3Approval({
          policy: 'auto_review',
          origin: ORIGIN,
          method,
          pathAndQuery,
          personaHandle: null,
          bodyPreview: '{}',
          offline: false,
          llmCall,
        })
        assert.notEqual(res.stage, 'benign_fast_path', `${method} ${pathAndQuery}`)
        assert.equal(res.decision, 'escalate_human', `${method} ${pathAndQuery}`)
      }
    }
    for (const method of ['GET', 'HEAD']) {
      const res = await evaluateTier3Approval({
        policy: 'auto_review',
        origin: ORIGIN,
        method,
        pathAndQuery: '/api/x',
        personaHandle: 'user_a',
        offline: false,
        llmCall,
      })
      assert.equal(res.decision, 'approve', method)
      assert.equal(res.stage, 'benign_fast_path', method)
    }
  })
})
