// Loopback server for the FP-trap apps.
import { createServer, type RequestListener } from 'node:http'
import { closeServer, listenLoopback, originFor } from './safety.ts'

export interface RunningServer {
  origin: string
  port: number
  close: () => Promise<void>
}

export async function serve(app: RequestListener): Promise<RunningServer> {
  const server = createServer(app)
  const port = await listenLoopback(server)
  return { origin: originFor(port), port, close: () => closeServer(server) }
}
