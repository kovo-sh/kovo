/**
 * `@kovo-sh/cli` wire codec: a thrown server-function error crosses TanStack Start's wire as a seroval `Plugin`
 * node (type 25) tagged `$TSR/Error` (`createServerFnErrorResponse` -> `toCrossJSONAsync({ error }, { plugins })`).
 * The recorded body below is the exact output of the repo's own seroval + `@tanstack/router-core`
 * `defaultSerovalPlugins` for `{ error: new Error(MESSAGE) }`; the live encoder is re-run to keep it honest.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { defaultSerovalPlugins } from '@tanstack/router-core/ssr/client'
import { toCrossJSONAsync } from 'seroval'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const wire: any = await import(pathToFileURL(join(PKG_DIR, 'src/wire.mjs')).href)
const rpc: any = await import(pathToFileURL(join(PKG_DIR, 'src/rpc.mjs')).href)

const MESSAGE = 'Local lab is disabled: set KOVO_ALLOW_LOCAL_LAB=1 <x> "q"'
const RECORDED_ERROR_BODY =
  '{"t":10,"i":0,"p":{"k":["error"],"v":[{"t":25,"i":1,"s":{"message":{"t":1,"s":"Local lab is disabled: set ' +
  'KOVO_ALLOW_LOCAL_LAB=1 \\\\x3Cx> \\\\\\"q\\\\\\""}},"c":"$TSR/Error"}]},"o":0}'

test('wire decodes the recorded $TSR/Error plugin node (type 25) into an Error carrying the server message', async () => {
  const live = JSON.stringify(
    await toCrossJSONAsync(
      { error: new Error(MESSAGE) },
      { refs: new Map(), plugins: defaultSerovalPlugins },
    ),
  )
  assert.equal(
    live,
    RECORDED_ERROR_BODY,
    'the recorded body matches the server runtime encoder byte for byte',
  )
  const decoded = wire.decodeNode(JSON.parse(RECORDED_ERROR_BODY))
  assert.ok(decoded.error instanceof Error)
  assert.equal(decoded.error.message, MESSAGE)
  const bare = wire.decodeNode(JSON.parse(RECORDED_ERROR_BODY).p.v[0])
  assert.ok(bare instanceof Error)
  assert.equal(bare.message, MESSAGE)
})

test('wire fails closed on an unknown plugin tag or a malformed error plugin node', () => {
  assert.throws(
    () => wire.decodeNode({ t: 25, i: 0, s: {}, c: '$TSR/RawStream' }),
    /Unsupported RPC response plugin "\$TSR\/RawStream"/,
  )
  assert.throws(
    () => wire.decodeNode({ t: 25, i: 0, s: { message: { t: 0, s: 1 } }, c: '$TSR/Error' }),
    /Malformed RPC response \(error plugin message\)/,
  )
})

test('rpcCall surfaces a node-25 server error as its real message, not an undecodable response', async () => {
  for (const status of [200, 500]) {
    const ctx = {
      err: () => {},
      request: async () => ({
        status,
        headers: { 'content-type': 'application/json' },
        text: RECORDED_ERROR_BODY,
      }),
    }
    const conn = {
      url: 'http://127.0.0.1:8000',
      origin: 'http://127.0.0.1:8000',
      token: 'a'.repeat(64),
    }
    await assert.rejects(rpc.rpcCall(ctx, conn, 'createProject', {}), (error: Error) => {
      assert.doesNotMatch(error.message, /undecodable/)
      assert.match(
        error.message,
        /^createProject: Local lab is disabled: set KOVO_ALLOW_LOCAL_LAB=1/,
      )
      return true
    })
  }
})
