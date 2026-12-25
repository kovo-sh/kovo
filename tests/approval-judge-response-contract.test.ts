import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  LlmJudgePort,
  LlmJudgeProfile,
  LlmJudgeStreamRequest,
} from '../src/server/core/ports/llm-judge.ts'
import { llmJudgePort, registerLlmJudgePort } from '../src/server/core/ports/llm-judge.ts'
import { evaluateTier3Approval } from '../src/server/boundary/transport/approval-judge.ts'

const PROFILE = { id: 'judge-profile' } as LlmJudgeProfile
const VALID =
  '{"decision":"approve","riskLevel":"low","reason":"Reversible test-account profile probe."}'

function judgeWith(raw: string) {
  return evaluateTier3Approval({
    policy: 'auto_review',
    origin: requireCanonicalOrigin('https://api.example.com'),
    method: 'POST',
    pathAndQuery: '/api/profile/update',
    personaHandle: 'user_a',
    bodyPreview: '{"displayName":"Kovo Probe"}',
    offline: false,
    llmCall: async () => raw,
  })
}

test('C75-M13: a bare schema-valid JSON judge reply is the authoritative verdict', async () => {
  for (const raw of [VALID, `  \n${VALID}\n  `]) {
    const verdict = await judgeWith(raw)
    assert.equal(verdict.decision, 'approve')
    assert.equal(verdict.stage, 'safety_judge')
    assert.equal(verdict.decidedBy, 'auto-review:judge')
  }
})

test('C75-M13: fenced, prose-wrapped, multi-object, and schema-invalid replies fail closed to human approval', async () => {
  const cases: Record<string, string> = {
    fenced: `\`\`\`json\n${VALID}\n\`\`\``,
    bareFence: `\`\`\`\n${VALID}\n\`\`\``,
    prosePrefix: `Here is my verdict: ${VALID}`,
    proseSuffix: `${VALID}\nLet me know if you need more.`,
    multiObject: `${VALID}\n{"decision":"deny","riskLevel":"high","reason":"second object"}`,
    malformed: '{"decision":"approve","riskLevel":"low",',
    arrayWrapped: `[${VALID}]`,
    badDecision: '{"decision":"yes","riskLevel":"low","reason":"x"}',
    missingReason: '{"decision":"approve","riskLevel":"low"}',
    empty: '',
  }
  for (const [name, raw] of Object.entries(cases)) {
    const verdict = await judgeWith(raw)
    assert.equal(verdict.decision, 'escalate_human', name)
    assert.equal(verdict.stage, 'fail_safe', name)
    assert.equal(verdict.failSafe, true, name)
    assert.equal(verdict.failSafeReason, 'judge_invalid_response', name)
    assert.equal(verdict.riskLevel, 'high', name)
    assert.equal(verdict.judgeAttempts, 1, name)
  }
})

test('C75-M13: provider call site requests a tool-less strict-JSON completion and forwards the raw reply', async () => {
  const seen: LlmJudgeStreamRequest[] = []
  const reply = (text: string): LlmJudgePort => ({
    classifyFailure: llmJudgePort().classifyFailure,
    openFastStream: async (_profiles, purpose, request) => {
      assert.equal(purpose, 'approval-safety-judge')
      seen.push(request)
      return {
        async *[Symbol.asyncIterator]() {
          yield { type: 'text_delta', delta: text }
        },
        result: async () => ({ stopReason: 'stop' }),
      }
    },
  })
  const evaluate = () =>
    evaluateTier3Approval({
      policy: 'auto_review',
      origin: requireCanonicalOrigin('https://api.example.com'),
      method: 'POST',
      pathAndQuery: '/api/profile/update',
      personaHandle: 'user_a',
      bodyPreview: '{"displayName":"Kovo Probe"}',
      offline: false,
      profiles: [PROFILE],
    })

  let unregister = registerLlmJudgePort(reply(VALID))
  try {
    const verdict = await evaluate()
    assert.equal(verdict.decision, 'approve')
    assert.equal(verdict.stage, 'safety_judge')
  } finally {
    unregister()
  }

  unregister = registerLlmJudgePort(reply(`\`\`\`json\n${VALID}\n\`\`\``))
  try {
    const verdict = await evaluate()
    assert.equal(verdict.decision, 'escalate_human')
    assert.equal(verdict.failSafeReason, 'judge_invalid_response')
  } finally {
    unregister()
  }

  assert.equal(seen.length, 2)
  for (const request of seen) {
    assert.deepEqual(request.tools, [])
    assert.match(request.systemPrompt, /Return STRICT JSON ONLY/)
    assert.equal(request.messages.length, 1)
  }
})
