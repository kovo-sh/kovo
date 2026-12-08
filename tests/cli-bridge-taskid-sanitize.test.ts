/**
 * CLI-bridge dispatch contract: a default bridge concurrency that absorbs two concurrent 8-mission scans.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
// @ts-expect-error -- untyped ESM script
import * as bridgeCli from '../scripts/kovo-cli-bridge.mjs'

const { DEFAULT_MAX_CONCURRENCY, parseBridgeArgs } = bridgeCli as {
  DEFAULT_MAX_CONCURRENCY: number
  parseBridgeArgs: (argv: string[], env: Record<string, string>) => { maxConcurrency: number }
}

describe('cli bridge default concurrency', () => {
  it('defaults to 16 and stays overridable via flag or env', () => {
    assert.equal(DEFAULT_MAX_CONCURRENCY, 16)
    assert.equal(parseBridgeArgs(['--port', '0'], {}).maxConcurrency, 16)
    assert.equal(parseBridgeArgs(['--port', '0', '--max-concurrency', '3'], {}).maxConcurrency, 3)
    const env = { KOVO_CLI_BRIDGE_MAX_CONCURRENCY: '5' }
    assert.equal(parseBridgeArgs(['--port', '0'], env).maxConcurrency, 5)
    assert.throws(() => parseBridgeArgs(['--port', '0', '--max-concurrency', '17'], {}), /1\.\.16/)
  })
})
