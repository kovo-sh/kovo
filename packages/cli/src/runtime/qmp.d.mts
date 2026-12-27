export interface QmpStream {
  write(text: string): unknown
  on(event: 'data', cb: (chunk: Buffer | string) => void): unknown
  on(event: 'error', cb: (err: Error) => void): unknown
  on(event: 'close', cb: () => void): unknown
  destroy(): unknown
}
/** `poisoned`: the session is dead and its stream destroyed; without it only this one command failed. */
export interface QmpError {
  kind: 'error'
  reason: string
  poisoned?: true
}
export interface QmpEvent {
  event: string
  data?: Record<string, unknown>
  timestamp?: { seconds: number; microseconds: number }
}
export type QmpReply = { kind: 'ok'; value: unknown } | QmpError
export interface QmpSession {
  execute(command: string, args?: Record<string, unknown>): Promise<QmpReply>
  waitForEvent(name: string): Promise<{ kind: 'ok'; event: QmpEvent } | QmpError>
  close(): void
}
export const QMP_REPLY_TIMEOUT_MS: number
export function openQmpSession(
  stream: QmpStream,
  opts?: { timeoutMs?: number },
): Promise<{ kind: 'ok'; session: QmpSession } | QmpError>
export function humanMonitorCommand(session: QmpSession, commandLine: string): Promise<QmpReply>
