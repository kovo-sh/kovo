/**
 * The `kovo-sensor-bpf` daemon's JSON-lines frame contract (`ops/kovo-sensor-bpf/kovo-sensor-bpf.c` header): one
 * strict zod union, so a frame of any other shape is a malformed frame (a journal gap), never a guess. Requests are
 * answered in order on the event stream, so each ack is a causal point of it.
 */
import { z } from 'zod'

const isCanonicalU64 = (raw: string): boolean => {
  if (raw.length === 0 || raw.length > 20 || (raw.length > 1 && raw.startsWith('0'))) return false
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i)
    if (code < 48 || code > 57) return false
  }
  return BigInt(raw) <= 0xffff_ffff_ffff_ffffn
}
const u64 = z.string().refine(isCanonicalU64, 'must be a canonical decimal u64')
const v = z.literal(1)
const exec = {
  v,
  cgroupId: u64,
  filename: z.base64(),
  argv: z.array(z.base64()),
  ret: z.number().int(),
  truncated: z.boolean(),
}

export const ebpfFrameSchema = z.discriminatedUnion('type', [
  z.strictObject({ v, type: z.literal('watch_added'), cgroupIds: z.array(u64) }),
  z.strictObject({ v, type: z.literal('watch_removed'), cgroupIds: z.array(u64) }),
  z.strictObject({ v, type: z.literal('fenced'), seq: u64 }),
  z.strictObject({ v, type: z.literal('uprobe_added'), offset: u64 }),
  z.strictObject({
    v,
    type: z.literal('uprobe_failed'),
    offset: u64,
    errno: z.number().int().nonnegative(),
  }),
  z.strictObject({ ...exec, type: z.literal('execve') }),
  z.strictObject({ ...exec, type: z.literal('execveat') }),
  z.strictObject({
    v,
    type: z.literal('file_open'),
    cgroupId: u64,
    dev: u64,
    ino: u64,
    flags: z.number().int().nonnegative(),
  }),
  z.strictObject({
    v,
    type: z.literal('connect4'),
    cgroupId: u64,
    proto: z.enum(['tcp', 'udp']),
    daddr: z.ipv4(),
    dport: z.number().int().min(0).max(65_535),
  }),
  z.strictObject({
    v,
    type: z.literal('sqlite_prepare'),
    cgroupId: u64,
    sql: z.base64(),
    truncated: z.boolean(),
  }),
  z.strictObject({ v, type: z.literal('lost'), cgroupId: u64, count: z.number().int().positive() }),
])
export type EbpfFrame = z.infer<typeof ebpfFrameSchema>
/** A daemon answer to one client request, in request order. */
export type EbpfAckFrame = Extract<
  EbpfFrame,
  { type: 'watch_added' | 'watch_removed' | 'fenced' | 'uprobe_added' | 'uprobe_failed' }
>
export type EbpfEventFrame = Exclude<EbpfFrame, EbpfAckFrame>

/** One client request; its ack must answer exactly it (same ids, seq or offset), else the stream is a protocol fault. */
export type EbpfRequest =
  | { readonly op: 'watch_add' | 'watch_remove'; readonly cgroupIds: readonly string[] }
  | { readonly op: 'fence'; readonly seq: string }
  | { readonly op: 'uprobe_add'; readonly path: string; readonly offset: string }

export const ebpfRequestLine = (request: EbpfRequest): string =>
  `${JSON.stringify(
    request.op === 'uprobe_add'
      ? { v: 1, ...request, path: Buffer.from(request.path, 'utf8').toString('base64') }
      : { v: 1, ...request },
  )}\n`

const sameIds = (a: readonly string[], b: readonly string[]): boolean => {
  const x = [...a].sort()
  const y = [...b].sort()
  return x.length === y.length && x.every((id, i) => id === y[i])
}

export function ackAnswers(request: EbpfRequest, ack: EbpfAckFrame): boolean {
  switch (request.op) {
    case 'watch_add':
      return ack.type === 'watch_added' && sameIds(ack.cgroupIds, request.cgroupIds)
    case 'watch_remove':
      return ack.type === 'watch_removed' && sameIds(ack.cgroupIds, request.cgroupIds)
    case 'fence':
      return ack.type === 'fenced' && ack.seq === request.seq
    case 'uprobe_add':
      return (
        (ack.type === 'uprobe_added' || ack.type === 'uprobe_failed') &&
        ack.offset === request.offset
      )
    default:
      return request satisfies never
  }
}

export const isAckFrame = (frame: EbpfFrame): frame is EbpfAckFrame =>
  frame.type === 'watch_added' ||
  frame.type === 'watch_removed' ||
  frame.type === 'fenced' ||
  frame.type === 'uprobe_added' ||
  frame.type === 'uprobe_failed'

/** Parse one frame line; `null` for anything that is not exactly one contract frame. */
export function parseEbpfFrame(line: Buffer): EbpfFrame | null {
  let raw: unknown
  try {
    raw = JSON.parse(line.toString('utf8')) as unknown
  } catch {
    return null
  }
  const parsed = ebpfFrameSchema.safeParse(raw)
  return parsed.success ? parsed.data : null
}
