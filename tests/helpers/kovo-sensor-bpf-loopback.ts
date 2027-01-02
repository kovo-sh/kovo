/**
 * A loopback AF_UNIX stand-in for the host `kovo-sensor-bpf` daemon's wire (the external boundary of
 * `lab-ebpf-sensor-collector.ts`): it answers every request in order exactly as the daemon contract in
 * `ops/kovo-sensor-bpf/kovo-sensor-bpf.c` does (`watch_add` -> `watch_added`, `watch_remove` -> `watch_removed`,
 * `fence` -> `fenced`, `uprobe_add` -> `uprobe_added`). Tests write event frames on the client socket themselves.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { listenDisposableStream } from '../../src/server/runtime/disposable-handles.ts'

export interface SensorRequest {
  readonly op: string
  readonly cgroupIds?: string[]
  readonly seq?: string
  readonly path?: string
  readonly offset?: string
}

export interface LoopbackSensorDaemon {
  readonly socketPath: string
  /** The first client, once its first `watch_add` arrived (and was acked). */
  readonly client: Promise<{ socket: Socket; watchAdd: { cgroupIds: string[] } }>
  /** Every request received, in arrival order. */
  readonly requests: SensorRequest[]
}

export interface LoopbackSensorOptions {
  /** Rewrite the ids of the FIRST `watch_add` ack (a lying daemon). */
  readonly firstAck?: (want: string[]) => string[]
  /** Refuse every `uprobe_add` with this errno, or each one as its host path answers (`undefined` attaches). */
  readonly uprobeErrno?: number | ((hostPath: string) => number | undefined)
  /** Write frames before the default answer of `request` (e.g. events that precede a `fenced`). */
  readonly before?: (request: SensorRequest, socket: Socket) => void
}

export const sensorFrame = (value: Record<string, unknown>): string =>
  `${JSON.stringify({ v: 1, ...value })}\n`

function answer(request: SensorRequest, refusal: LoopbackSensorOptions['uprobeErrno']): string {
  switch (request.op) {
    case 'watch_add':
      return sensorFrame({ type: 'watch_added', cgroupIds: request.cgroupIds })
    case 'watch_remove':
      return sensorFrame({ type: 'watch_removed', cgroupIds: request.cgroupIds })
    case 'fence':
      return sensorFrame({ type: 'fenced', seq: request.seq })
    case 'uprobe_add': {
      const uprobeErrno =
        typeof refusal === 'function'
          ? refusal(Buffer.from(request.path ?? '', 'base64').toString('utf8'))
          : refusal
      return sensorFrame(
        uprobeErrno === undefined
          ? { type: 'uprobe_added', offset: request.offset }
          : { type: 'uprobe_failed', offset: request.offset, errno: uprobeErrno },
      )
    }
    default:
      throw new Error(`loopback sensor daemon: unknown op ${request.op}`)
  }
}

export async function loopbackSensorDaemon(
  t: Pick<TestContext, 'after'>,
  opts: LoopbackSensorOptions = {},
): Promise<LoopbackSensorDaemon> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ksb-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'sensor.sock')
  const requests: SensorRequest[] = []
  let deliver: (value: Awaited<LoopbackSensorDaemon['client']>) => void = () => undefined
  const client = new Promise<Awaited<LoopbackSensorDaemon['client']>>(
    resolve => (deliver = resolve),
  )
  let first = true
  const onConnection = (socket: Socket): void => {
    let buf = ''
    socket.on('data', chunk => {
      buf += chunk.toString('utf8')
      for (let nl = buf.indexOf('\n'); nl >= 0; nl = buf.indexOf('\n')) {
        const request = JSON.parse(buf.slice(0, nl)) as SensorRequest
        buf = buf.slice(nl + 1)
        requests.push(request)
        opts.before?.(request, socket)
        if (first && request.op === 'watch_add') {
          first = false
          const want = request.cgroupIds ?? []
          const cgroupIds = opts.firstAck?.(want) ?? want
          socket.write(sensorFrame({ type: 'watch_added', cgroupIds }))
          deliver({ socket, watchAdd: { cgroupIds: want } })
        } else socket.write(answer(request, opts.uprobeErrno))
      }
    })
  }
  await listenDisposableStream({ defer: fn => t.after(fn) }, onConnection, { socketPath })
  return { socketPath, client, requests }
}
