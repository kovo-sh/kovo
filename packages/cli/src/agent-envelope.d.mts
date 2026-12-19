export function emitAgentEnvelope<T extends { exitCode: number }>(
  envelope: T,
  stdout: { write(chunk: string): unknown },
): T['exitCode']
