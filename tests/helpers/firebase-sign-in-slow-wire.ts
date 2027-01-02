/**
 * For a review of the repairs to Kovo's Firebase sign-in: the lab's gate and its sign-in service as one slow receiver. It opens
 * the tunnel at once, may keep back the handshake, may stop reading in the middle of a request, and never answers. What it got
 * is kept as decrypted bytes, whole or not.
 */
import { createServer as createHttpServer } from 'node:http'
import net from 'node:net'
import { resolve } from 'node:path'
import type { TestContext } from 'node:test'
import tls from 'node:tls'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../../src/domain.ts'

const labCa: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src/lab-ca.mjs')).href
)

/** `handshake`: waits with the tunnel open. `stopsReading`: after the first bytes of a request, until `readOn`. */
export async function openSlowWire(
  t: TestContext,
  host: string,
  {
    handshake = async () => undefined,
    stopsReading = false,
  }: { readonly handshake?: () => Promise<void>; readonly stopsReading?: boolean } = {},
) {
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, [host], Date.now())
  const chunks: Buffer[] = []
  const first = Promise.withResolvers<void>()
  const gone = Promise.withResolvers<void>()
  const tunnelled = Promise.withResolvers<void>()
  const sockets = new Set<net.Socket>()
  let reader: tls.TLSSocket | null = null
  const front = tls.createServer({ cert: leaf.cert, key: leaf.key }, socket => {
    reader = socket
    sockets.add(socket)
    socket.on('error', () => socket.destroy())
    socket.on('close', () => gone.resolve())
    socket.on('data', (chunk: Buffer) => {
      chunks.push(chunk)
      if (stopsReading && chunks.length === 1) socket.pause()
      first.resolve()
    })
  })
  front.on('tlsClientError', () => undefined)
  await new Promise<void>(done => front.listen(0, '127.0.0.1', done))
  const { port } = front.address() as net.AddressInfo
  const gate = createHttpServer()
  gate.on('connect', (_req, socket: net.Socket) => {
    sockets.add(socket)
    socket.on('error', () => socket.destroy())
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
    tunnelled.resolve()
    void handshake().then(() => {
      const upstream = net.connect(port, '127.0.0.1', () => void upstream.pipe(socket))
      socket.pipe(upstream)
      sockets.add(upstream)
      upstream.on('error', () => upstream.destroy())
      // A reset connection ends no pipe by itself; what was read from it until then still goes on.
      if (socket.destroyed) upstream.end()
      else socket.on('close', () => upstream.end())
    })
  })
  await new Promise<void>(done => gate.listen(0, '127.0.0.1', done))
  t.after(() => {
    for (const socket of sockets) socket.destroy()
    gate.closeAllConnections()
    gate.close()
    front.close()
  })
  const routes: LabVendorRoutes = {
    ...{ kind: 'gate', caPem: ca.cert as string },
    proxy: { host: '127.0.0.1', port: (gate.address() as net.AddressInfo).port },
    hosts: [{ host, vendor: 'firebase', label: 'Firebase' }],
  }
  return {
    ...{ routes, tunnelled: tunnelled.promise, first: first.promise, gone: gone.promise },
    readOn: () => void reader?.resume(),
    got: () => Buffer.concat(chunks).toString('utf8'),
  }
}
