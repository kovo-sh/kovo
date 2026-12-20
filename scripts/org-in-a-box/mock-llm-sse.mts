// ORG-SIM mock-model gateway SSE wire serializers (`responses` + `chat/completions`), extracted from
// `acme-org-server.mjs`, which owns the gateway routing. Zero npm dependencies (node builtins only).
import type { ServerResponse } from 'node:http'

/** The protocol-neutral request fields the serializers read (see `normalizeModelRequest`). */
export interface SseModelRequest {
  model: string
  system: string
  userTexts: string[]
}

/** A scripted gateway reply (see `routeModelRequest`). */
export interface SseReply {
  text: string
  calls: { name: string; arguments: unknown }[]
  turn?: number
}

type ResponsesItem =
  | {
      id: string
      type: 'message'
      status: string
      role: 'assistant'
      content: { type: 'output_text'; text: string; annotations: [] }[]
    }
  | {
      id: string
      type: 'function_call'
      status: string
      call_id: string
      name: string
      arguments: string
    }

function usageFor(req: SseModelRequest, reply: SseReply): { input: number; output: number } {
  const input = Math.max(64, Math.ceil((req.system.length + req.userTexts.join('').length) / 4))
  const output =
    40 + Math.ceil(JSON.stringify(reply.calls).length / 4) + Math.ceil(reply.text.length / 4)
  return { input, output }
}

export function writeResponsesSse(
  res: ServerResponse,
  req: SseModelRequest,
  reply: SseReply,
  seq: number,
  conv: string | undefined,
): void {
  const { input, output } = usageFor(req, reply)
  const turn = reply.turn ?? 0
  const convTag = conv ?? `s${seq}`
  const items: ResponsesItem[] = []
  if (reply.text)
    items.push({
      id: `msg_${seq}`,
      type: 'message',
      status: 'completed',
      role: 'assistant',
      content: [{ type: 'output_text', text: reply.text, annotations: [] }],
    })
  reply.calls.forEach((c, i) =>
    items.push({
      id: `fc_${seq}_${i}`,
      type: 'function_call',
      status: 'completed',
      call_id: `call_${convTag}_t${turn}_${i}`,
      name: c.name,
      arguments: JSON.stringify(c.arguments),
    }),
  )
  const usage = {
    input_tokens: input,
    output_tokens: output,
    total_tokens: input + output,
    input_tokens_details: { cached_tokens: 0 },
    output_tokens_details: { reasoning_tokens: 0 },
  }
  const response = {
    id: `resp_${seq}`,
    object: 'response',
    created_at: Math.floor(Date.now() / 1000),
    status: 'completed',
    model: req.model,
    output: items,
    usage,
  }
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
  })
  const emit = (data: { type: string } & Record<string, unknown>) =>
    res.write(`event: ${data.type}\ndata: ${JSON.stringify(data)}\n\n`)
  emit({ type: 'response.created', response: { ...response, status: 'in_progress', output: [] } })
  items.forEach((item, idx) => {
    if (item.type === 'message') {
      const text = item.content[0].text
      emit({
        type: 'response.output_item.added',
        output_index: idx,
        item: { ...item, status: 'in_progress', content: [] },
      })
      emit({
        type: 'response.content_part.added',
        item_id: item.id,
        output_index: idx,
        content_index: 0,
        part: { type: 'output_text', text: '', annotations: [] },
      })
      emit({
        type: 'response.output_text.delta',
        item_id: item.id,
        output_index: idx,
        content_index: 0,
        delta: text,
      })
      emit({
        type: 'response.output_text.done',
        item_id: item.id,
        output_index: idx,
        content_index: 0,
        text,
      })
      emit({
        type: 'response.content_part.done',
        item_id: item.id,
        output_index: idx,
        content_index: 0,
        part: { type: 'output_text', text, annotations: [] },
      })
    } else {
      emit({
        type: 'response.output_item.added',
        output_index: idx,
        item: { ...item, status: 'in_progress', arguments: '' },
      })
      emit({
        type: 'response.function_call_arguments.delta',
        item_id: item.id,
        output_index: idx,
        delta: item.arguments,
      })
      emit({
        type: 'response.function_call_arguments.done',
        item_id: item.id,
        output_index: idx,
        name: item.name,
        arguments: item.arguments,
      })
    }
    emit({ type: 'response.output_item.done', output_index: idx, item })
  })
  emit({ type: 'response.completed', response })
  res.end('data: [DONE]\n\n')
}

export function writeChatSse(
  res: ServerResponse,
  req: SseModelRequest,
  reply: SseReply,
  seq: number,
  conv: string | undefined,
): void {
  const { input, output } = usageFor(req, reply)
  const turn = reply.turn ?? 0
  const convTag = conv ?? `s${seq}`
  const base = {
    id: `chatcmpl_${seq}`,
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: req.model,
  }
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
  })
  const emit = (data: Record<string, unknown>) => res.write(`data: ${JSON.stringify(data)}\n\n`)
  emit({
    ...base,
    choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }],
  })
  if (reply.text)
    emit({ ...base, choices: [{ index: 0, delta: { content: reply.text }, finish_reason: null }] })
  reply.calls.forEach((c, i) =>
    emit({
      ...base,
      choices: [
        {
          index: 0,
          delta: {
            tool_calls: [
              {
                index: i,
                id: `call_${convTag}_t${turn}_${i}`,
                type: 'function',
                function: { name: c.name, arguments: JSON.stringify(c.arguments) },
              },
            ],
          },
          finish_reason: null,
        },
      ],
    }),
  )
  emit({
    ...base,
    choices: [{ index: 0, delta: {}, finish_reason: reply.calls.length ? 'tool_calls' : 'stop' }],
    usage: {
      prompt_tokens: input,
      completion_tokens: output,
      total_tokens: input + output,
      prompt_tokens_details: { cached_tokens: 0 },
    },
  })
  res.end('data: [DONE]\n\n')
}
