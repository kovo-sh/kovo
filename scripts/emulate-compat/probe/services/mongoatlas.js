// MongoDB Atlas. Apps reach their data through the official `mongodb` driver (MongoDB wire protocol), and
// infrastructure code through the Atlas Admin API v2 (HTTP Digest with a programmatic API key, plain fetch here:
// MongoDB ships no official Node Admin API client). The Atlas Data API was retired by MongoDB in September 2025.
import { MongoClient } from 'mongodb'
import {
  bogus,
  describe,
  differs,
  emulateUrl,
  expectOk,
  expectRefused,
  missing,
  probe,
  works,
} from '../lib.js'

export const service = 'mongoatlas'

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const base = emulateUrl(seed.port)
  const p = (call, fn) => probe(service, call, fn)
  const admin = (path, init = {}) =>
    fetch(`${base}/api/atlas/v2${path}`, {
      ...init,
      headers: { accept: 'application/vnd.atlas.2025-03-12+json', ...init.headers },
    }).then(async r => {
      if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status })
      return r.json()
    })
  const out = []
  out.push(
    await p('mongodb driver connect + find (wire protocol)', async () => {
      const url = new URL(base)
      const mongo = new MongoClient(`mongodb://${url.hostname}:${url.port}/test`, {
        serverSelectionTimeoutMS: 3_000,
        directConnection: true,
      })
      try {
        await mongo.connect()
        await mongo.db('test').collection('items').findOne({})
        return works()
      } catch (err) {
        return missing(`mongodb:// wire protocol (driver: ${describe(err)})`, 'no')
      } finally {
        await mongo.close()
      }
    }),
  )
  out.push(
    await p('auth: Admin API without credentials refused', () =>
      expectRefused('GET /api/atlas/v2/groups', () => admin('/groups')),
    ),
  )
  out.push(
    await p('auth: Admin API with a made-up Digest key refused', () =>
      expectRefused('GET /api/atlas/v2/groups', () =>
        admin('/groups', {
          headers: {
            authorization: `Digest username="${bogus()}", realm="MMS Public API", nonce="x", uri="/api/atlas/v2/groups", response="${bogus()}"`,
          },
        }),
      ),
    ),
  )
  out.push(
    await p('Admin API groups list (results + totalCount)', () =>
      expectOk(
        'GET /api/atlas/v2/groups',
        () => admin('/groups?itemsPerPage=1&pageNum=1'),
        r =>
          Array.isArray(r.results) && typeof r.totalCount === 'number'
            ? works()
            : differs(`list keys: ${Object.keys(r)}`, 'yes'),
      ),
    ),
  )
  out.push(
    await p('Admin API clusters list', () =>
      expectOk(
        'GET /api/atlas/v2/groups/:id/clusters',
        async () => {
          const groups = await admin('/groups')
          return admin(`/groups/${groups.results[0].id}/clusters`)
        },
        r =>
          r.results?.some(c => c.name === seed.clusters[0].name)
            ? works()
            : differs('seeded cluster not listed', 'no'),
      ),
    ),
  )
  out.push(
    await p('Data API findOne (retired by MongoDB in 2025)', () =>
      expectOk(
        'POST /app/data-api/v1/action/findOne',
        () =>
          fetch(`${base}/app/data-api/v1/action/findOne`, {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'api-key': bogus() },
            body: JSON.stringify({
              dataSource: seed.clusters[0].name,
              database: 'test',
              collection: 'items',
              filter: {},
            }),
          }).then(r => r.status),
        status =>
          status === 200
            ? differs(
                'emulates the retired Data API and accepts a made-up api-key; current apps use the driver',
                'no',
              )
            : works(),
      ),
    ),
  )
  return out
}
