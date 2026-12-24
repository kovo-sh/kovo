// The network front of a lab's `kovo-ext` container (`packages/cli/src/lab-ext.mjs`): one TCP listener per fake, each
// connection piped byte for byte to that fake's Unix socket. It holds no state, so whoever holds the fakes' records can
// change (the lab's own service, a running scan, a benchmark seeding run) while the names and ports stay the same.
//
//   lab boot   `scripts/lab-ext.ts` imports it in the service that also holds the records. While they change hands the
//              sockets are gone for a moment, so a new connection waits for them (`missing: 'wait'`).
//   benchmark  the seeding process holds the records, so the container runs this file alone:
//              `node --input-type=module -e <this file>` with the config in KOVO_LAB_EXT_FRONT (JSON). A missing socket
//              means that process is gone, so the connection is refused (`missing: 'refuse'`).
//
// Zero dependencies.
import net from 'node:net'
import tls from 'node:tls'

/**
 * @typedef {{ socket: string, port: number }} FrontPipe TCP `port` to `<dir>/<socket>`
 * @typedef {{ port: number, cert: string, key: string, socket: string }} FrontTls HTTPS `port`, decrypted, to a socket
 * @typedef {{ dir: string, bind: string, pipes: FrontPipe[], tls: FrontTls | null, missing: 'wait' | 'refuse' }} FrontConfig
 * @typedef {{ ports: number[], tlsPort: number | null, close: () => Promise<void> }} Front `ports`: in `pipes` order
 */

export const FRONT_CONFIG_ENV = 'KOVO_LAB_EXT_FRONT'
/** Pause between two looks for a socket that is changing hands. */
const LOOK_AGAIN_MS = 50
/** A socket nobody serves right now: not created yet, or left by a holder that is gone. */
const UNSERVED = ['ENOENT', 'ECONNREFUSED']

/** @param {FrontConfig} config @returns {Promise<Front>} */
export async function startLabExtFront(config) {
  const clients = new Set()
  const pipeTo = socket => client => {
    clients.add(client)
    client.on('close', () => clients.delete(client))
    client.on('error', () => client.destroy())
    const dial = () => {
      if (client.destroyed) return
      const upstream = net.connect({ path: config.dir + '/' + socket })
      const unserved = error => {
        if (config.missing === 'wait' && UNSERVED.includes(error.code)) setTimeout(dial, LOOK_AGAIN_MS)
        else client.destroy()
      }
      upstream.once('error', unserved)
      upstream.once('connect', () => {
        upstream.off('error', unserved)
        upstream.on('error', () => client.destroy())
        upstream.on('close', () => client.destroy())
        client.on('close', () => upstream.destroy())
        client.pipe(upstream).pipe(client)
      })
    }
    dial()
  }
  const listen = (server, port) =>
    new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, config.bind, () => {
        server.off('error', reject)
        resolve(server.address().port)
      })
    })
  const servers = config.pipes.map(({ socket }) => net.createServer(pipeTo(socket)))
  const ports = []
  for (const [i, server] of servers.entries()) ports.push(await listen(server, config.pipes[i].port))
  let tlsPort = null
  if (config.tls !== null) {
    const { cert, key, port, socket } = config.tls
    const secure = tls.createServer({ cert, key }, pipeTo(socket))
    // A failed handshake is the client's: it never reaches a fake.
    secure.on('tlsClientError', () => {})
    servers.push(secure)
    tlsPort = await listen(secure, port)
  }
  return {
    ports,
    tlsPort,
    close: async () => {
      for (const client of clients) client.destroy()
      await Promise.all(servers.map(server => new Promise(done => server.close(done))))
    },
  }
}

const own = process.env[FRONT_CONFIG_ENV]
if (own !== undefined) await startLabExtFront(JSON.parse(own))
