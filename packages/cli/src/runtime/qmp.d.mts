export interface QmpStream {
  write(text: string): unknown
  on(event: 'data', cb: (chunk: Buffer | string) => void): unknown
  on(event: 'error', cb: (err: Error) => void): unknown
  on(event: 'close', cb: () => void): unknown
  destroy(): unknown
}
export type QmpReply =
  | { kind: 'ok'; value: unknown }
  | { kind: 'error'; reason: string }
export interface QmpSession {
  execute(command: string, args?: Record<string, unknown>): Promise<QmpReply>
  close(): void
}
export const QMP_REPLY_TIMEOUT_MS: number
export function openQmpSession(
  stream: QmpStream,
  opts?: { timeoutMs?: number },
): Promise<{ kind: 'ok'; session: QmpSession } | { kind: 'error'; reason: string }>
export function humanMonitorCommand(session: QmpSession, commandLine: string): Promise<QmpReply>
