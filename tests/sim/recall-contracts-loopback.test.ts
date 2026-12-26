/**
 * The recall contracts over real sockets: the real `Execution` against fault apps on `127.0.0.1` and the scripted model
 * behind a real `/v1/responses` listener. Their 8 seeds run in the `recall-contracts-loopback-shard-<k>.test.ts` files,
 * pinned complete here.
 *
 * @recall-contracts-lane loopback
 */
import { test } from 'node:test'
import { assertLaneCovered } from './recall-contracts-shards.ts'

test('the shard files own every loopback seed', () => assertLaneCovered('loopback'))
