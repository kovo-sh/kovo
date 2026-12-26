/**
 * Boundary -> runtime/orchestration port inversion (Council 15 Phase 2), runtime half: the Tier-3 Safety Judge
 * reaches the provider stack only through `core/ports/llm-judge.ts` (registered by `runtime/llm/provider.ts` at
 * load); the registered judge adapter stays the SAME provider classifier (one authoritative path) and an
 * unregistered port fails closed. The import-edge half is `scripts/static-invariants/boundary-runtime-port-dag.mts`
 * (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { createSafetyJudgeLlmCall } from '../src/server/boundary/transport/approval-judge.ts'
import { llmJudgePort, registerLlmJudgePort } from '../src/server/core/ports/llm-judge.ts'
import type { LlmJudgePort, LlmJudgeProfile } from '../src/server/core/ports/llm-judge.ts'
import { classifyProviderFailure, QuotaExhaustedError } from '../src/server/runtime/llm/provider.ts'

const PROFILE = { id: 'judge-profile' } as LlmJudgeProfile

describe('boundary -> runtime/orchestration port inversion', () => {
  test('provider.ts registers the authoritative classifier on load', () => {
    assert.equal(llmJudgePort().classifyFailure, classifyProviderFailure)
  })

  test('judge call routes redacted prompts through the port and rethrows typed provider failures', async () => {
    const real = llmJudgePort()
    const seen: Array<{
      purpose: string
      profiles: number
      systemPrompt: string
      user: string
      runId?: string
      hasFetch: boolean
    }> = []
    const fake: LlmJudgePort = {
      classifyFailure: real.classifyFailure,
      openFastStream: async (profiles, purpose, request, options) => {
        seen.push({
          purpose,
          profiles: profiles.length,
          systemPrompt: request.systemPrompt,
          user: request.messages[0]!.content,
          runId: options.runId,
          hasFetch: typeof options.fetch === 'function',
        })
        return {
          async *[Symbol.asyncIterator]() {
            yield { type: 'text_delta', delta: '  {"ok":true}  ' }
          },
          result: async () => ({ stopReason: 'stop' }),
        }
      },
    }
    const unregister = registerLlmJudgePort(fake)
    try {
      const call = createSafetyJudgeLlmCall([PROFILE], {
        runId: 'run-1',
        secrets: [{ value: 'hunter2-secret', placeholder: '[s]' }],
        signal: undefined,
      })
      assert.equal(
        await call({ systemPrompt: 'sys hunter2-secret', userPrompt: 'user hunter2-secret' }),
        '{"ok":true}',
      )
      assert.deepEqual(seen, [
        {
          purpose: 'approval-safety-judge',
          profiles: 1,
          systemPrompt: 'sys [s]',
          user: 'user [s]',
          runId: 'run-1',
          hasFetch: false,
        },
      ])
    } finally {
      unregister()
    }

    const failing = registerLlmJudgePort({
      classifyFailure: real.classifyFailure,
      openFastStream: async () => ({
        async *[Symbol.asyncIterator]() {},
        result: async () => ({
          stopReason: 'error',
          // pi-ai's `formatProviderError` envelope: the status is structured, the prose is never read.
          errorMessage: 'kovo API error (402): {"message":"Insufficient credits"}',
        }),
      }),
    })
    try {
      const call = createSafetyJudgeLlmCall([PROFILE], { runId: undefined, signal: undefined })
      await assert.rejects(
        () => call({ systemPrompt: 's', userPrompt: 'u' }),
        (err: unknown) => err instanceof QuotaExhaustedError,
      )
    } finally {
      failing()
      registerLlmJudgePort(real)
    }
  })

  test('an unregistered port fails closed (rejects with a diagnostic, classifies nothing)', async () => {
    const real = llmJudgePort()
    registerLlmJudgePort(real)() // unregister -> inert placeholder
    try {
      assert.equal(llmJudgePort().classifyFailure(new Error('429 rate limited')), null)
      const call = createSafetyJudgeLlmCall([PROFILE], { runId: undefined, signal: undefined })
      await assert.rejects(() => call({ systemPrompt: 's', userPrompt: 'u' }), /not registered/)
    } finally {
      registerLlmJudgePort(real)
    }
  })
})
