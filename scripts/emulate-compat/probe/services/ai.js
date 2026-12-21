// The AI service (OpenAI Responses / Chat Completions and Anthropic Messages), driven by the official `openai` and
// `@anthropic-ai/sdk` clients.
import Anthropic from '@anthropic-ai/sdk'
import OpenAI from 'openai'
import { bogus, differs, emulateUrl, expectOk, expectRefused, probe, works } from '../lib.js'

export const service = 'ai'

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const base = emulateUrl(seed.port)
  const openai = apiKey => new OpenAI({ apiKey, baseURL: `${base}/v1`, maxRetries: 0 })
  const model = seed.models[0]
  const p = (call, fn) => probe(service, call, fn)
  const out = []
  out.push(
    await p('auth: made-up OpenAI key refused', () =>
      expectRefused('POST /v1/chat/completions', () =>
        openai(bogus('sk-proj-')).chat.completions.create({
          model,
          messages: [{ role: 'user', content: 'hi' }],
        }),
      ),
    ),
  )
  out.push(
    await p('auth: made-up Anthropic key refused', () =>
      expectRefused('POST /v1/messages', () =>
        new Anthropic({ apiKey: bogus('sk-ant-'), baseURL: base, maxRetries: 0 }).messages.create({
          model,
          max_tokens: 16,
          messages: [{ role: 'user', content: 'hi' }],
        }),
      ),
    ),
  )
  out.push(
    await p('chat.completions.create', () =>
      expectOk(
        'POST /v1/chat/completions',
        () =>
          openai('sk-test').chat.completions.create({
            model,
            messages: [{ role: 'user', content: 'hello' }],
          }),
        r =>
          typeof r.choices?.[0]?.message?.content === 'string'
            ? works()
            : differs('no choices[0].message.content', 'yes'),
      ),
    ),
  )
  out.push(
    await p('chat.completions streaming', () =>
      expectOk(
        'POST /v1/chat/completions stream',
        async () => {
          let text = ''
          for await (const chunk of await openai('sk-test').chat.completions.create({
            model,
            stream: true,
            messages: [{ role: 'user', content: 'hello' }],
          }))
            text += chunk.choices[0]?.delta?.content ?? ''
          return text
        },
        text => (text.length > 0 ? works() : differs('stream produced no text', 'yes')),
      ),
    ),
  )
  out.push(
    await p('responses.create with a forced tool call', () =>
      expectOk(
        'POST /v1/responses',
        () =>
          openai('sk-test').responses.create({
            model,
            input: 'weather?',
            tools: [
              {
                type: 'function',
                name: 'get_weather',
                parameters: {
                  type: 'object',
                  properties: { city: { type: 'string' } },
                  required: ['city'],
                },
                strict: false,
              },
            ],
            tool_choice: { type: 'function', name: 'get_weather' },
          }),
        r =>
          r.output?.some(o => o.type === 'function_call')
            ? works()
            : differs('no function_call output', 'yes'),
      ),
    ),
  )
  out.push(
    await p('anthropic messages.create', () =>
      expectOk(
        'POST /v1/messages',
        () =>
          new Anthropic({ apiKey: 'sk-ant-test', baseURL: base, maxRetries: 0 }).messages.create({
            model,
            max_tokens: 64,
            messages: [{ role: 'user', content: 'hello' }],
          }),
        r => (r.content?.[0]?.type === 'text' ? works() : differs('no text content block', 'yes')),
      ),
    ),
  )
  return out
}
