/**
 * L4 #4: per-exchange custody stamps bind the exact request slot (`param`) that carries a host-minted challenge on
 * every body shape a proof script sends: JSON, form-urlencoded, multipart (structured byte-transport parts and a
 * text-transport `multipart/form-data` body), GraphQL `variables`, tRPC `{ json }`, and the query string.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, it } from 'node:test'

import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { paramMapFromArmArgs as inlineParamMapFromArmArgs } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  paramMapFromArmArgs,
  proveExchangeStamper,
  type ProveExchangeCustodyTarget,
} from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import type { ProveMultipartWirePart } from '../src/server/verify/coding-prove/prove-http-body.ts'

const RUN = 'custody-slots'
const ORIGIN = 'http://127.0.0.1:9'

const target = (
  pathAndQuery: string,
  requestBody?: string,
  method = 'POST',
): ProveExchangeCustodyTarget => ({
  exchangeId: `x-${Math.random().toString(16).slice(2)}`,
  origin: ORIGIN,
  method,
  pathAndQuery,
  ...(requestBody !== undefined ? { requestBody } : {}),
})

/** A text-transport multipart body exactly as an RFC 7578 encoder lays it out. */
function multipartText(fields: Record<string, string>): string {
  const boundary = '----KovoFormBoundarytest0123456789'
  const parts = Object.entries(fields).map(
    ([name, value]) =>
      `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`,
  )
  return `${parts.join('')}--${boundary}--\r\n`
}

const transcriptOf = (parts: readonly ProveMultipartWirePart[]): string =>
  parts.map(p => `--part name=${JSON.stringify(p.name)}\r\n${p.value ?? ''}`).join('\r\n')

describe('prove exchange custody slot extraction', () => {
  const oracle = new HostMintedOracle()

  const booleanParam = (
    build: (armValue: string) => {
      t: ProveExchangeCustodyTarget
      parts?: ProveMultipartWirePart[]
    },
  ): string | null | undefined => {
    const challenge = oracle.mintBooleanPair('42', { binding: { runId: RUN } })
    const { t, parts } = build(challenge.trueValue)
    const stamp = proveExchangeStamper(oracle, [{ kind: 'boolean', arm: 'true', challenge }], parts)
    const out = stamp!(t)
    assert.ok('hostBooleanPair' in out)
    return out.hostBooleanPair.nonceStamp?.param
  }

  const CASES: Record<
    string,
    {
      readonly expected: string
      readonly build: (v: string) => {
        t: ProveExchangeCustodyTarget
        parts?: ProveMultipartWirePart[]
      }
    }
  > = {
    json: {
      expected: 'body:id',
      build: v => ({ t: target('/api/items', JSON.stringify({ note: 'n', id: v })) }),
    },
    'form-urlencoded': {
      expected: 'body:id',
      build: v => ({
        t: target('/api/items', new URLSearchParams({ note: 'n', id: v }).toString()),
      }),
    },
    'multipart (structured byte-transport parts)': {
      expected: 'body:id',
      build: v => {
        const parts = [
          { name: 'note', value: 'n' },
          { name: 'id', value: v },
          { name: 'file', contentBase64: Buffer.from('png').toString('base64'), filename: 'a.png' },
        ]
        return { t: target('/upload', transcriptOf(parts)), parts }
      },
    },
    'multipart (text-transport form-data body)': {
      expected: 'body:id',
      build: v => ({ t: target('/upload', multipartText({ note: 'n', id: v })) }),
    },
    'GraphQL variables': {
      expected: 'body:variables.id',
      build: v => ({
        t: target(
          '/graphql',
          JSON.stringify({
            query: 'query Item($id: ID!) { item(id: $id) { id } }',
            variables: { id: v },
          }),
        ),
      }),
    },
    'tRPC {json}': {
      expected: 'body:json.id',
      build: v => ({ t: target('/api/trpc/item.get', JSON.stringify({ json: { id: v } })) }),
    },
    'query string': {
      expected: 'id',
      build: v => ({ t: target(`/api/items?${new URLSearchParams({ id: v })}`) }),
    },
  }

  for (const [name, c] of Object.entries(CASES)) {
    it(`${name} stamps param ${c.expected}`, () => {
      assert.equal(booleanParam(c.build), c.expected)
    })
  }

  it('expression challenges carried in a multipart part stamp the exact part name', () => {
    const challenge = oracle.mintExpressionChallenge('ssti', '*', { runId: RUN })
    const parts = [
      { name: 'title', value: 'plain' },
      { name: 'template', value: `a ${challenge.expressionSyntax} b` },
    ]
    const stamp = proveExchangeStamper(oracle, [{ kind: 'expression', challenge }], parts)
    const out = stamp!(target('/upload', transcriptOf(parts)))
    assert.ok('hostExpressionChallenge' in out)
    assert.equal(out.hostExpressionChallenge.nonceStamp?.param, 'body:template')
  })

  it('a GET-carried tRPC input stamps the same document leaf as its POST twin; the method gates it', () => {
    const challenge = oracle.mintExpressionChallenge('ssti', '*', { runId: RUN })
    const input = JSON.stringify({ json: { id: `a ${challenge.expressionSyntax} b` } })
    const path = `/api/trpc/item.get?${new URLSearchParams({ input })}`
    const stamp = proveExchangeStamper(oracle, [{ kind: 'expression', challenge }])!
    const paramOf = (t: ProveExchangeCustodyTarget) => {
      const out = stamp(t)
      assert.ok('hostExpressionChallenge' in out)
      return out.hostExpressionChallenge.nonceStamp?.param
    }
    assert.equal(paramOf(target(path, undefined, 'GET')), 'body:json.id')
    assert.equal(paramOf(target('/api/trpc/item.get', input)), 'body:json.id')
    // A POST never carries its document in the URL: the raw query key is the slot.
    assert.equal(paramOf(target(path)), 'input')
  })

  it('an ambiguous carrier (the value in two multipart parts) stamps no param (custody fails closed)', () => {
    assert.equal(
      booleanParam(v => {
        const parts = [
          { name: 'a', value: v },
          { name: 'b', value: v },
        ]
        return { t: target('/upload', transcriptOf(parts)), parts }
      }),
      null,
    )
  })
})

describe('coding-prove owns the arm param map (detached from the legacy verify RPC stack)', () => {
  const root = resolve(import.meta.dirname, '..')
  const config = loadResolverConfig(root)
  const tsFilesUnder = (rel: string): string[] =>
    readdirSync(join(root, rel), { withFileTypes: true }).flatMap(entry =>
      entry.isDirectory()
        ? tsFilesUnder(`${rel}/${entry.name}`)
        : entry.name.endsWith('.ts')
          ? [`${rel}/${entry.name}`]
          : [],
    )

  it('no coding-prove module imports verify/rpc/** or a verify-prove-handlers module', () => {
    const files = tsFilesUnder('src/server/verify/coding-prove')
    assert.ok(files.includes('src/server/verify/coding-prove/prove-exchange-custody.ts'))
    const offenders = files.flatMap(file =>
      extractResolvedImports(file, config)
        .filter(
          e =>
            e.resolved?.startsWith('src/server/verify/rpc/') === true ||
            /(^|\/)verify-prove-handlers[^/]*\.ts$/.test(e.resolved ?? ''),
        )
        .map(e => `${file} -> ${e.resolved} (${e.kind})`),
    )
    assert.deepEqual(offenders, [])
  })

  it('the inline prove handlers re-export the SAME binding (one implementation)', () => {
    assert.equal(inlineParamMapFromArmArgs, paramMapFromArmArgs)
  })

  it('flattens query keys, depth-5 JSON leaves and form fields into one slot map', () => {
    const filter = { query: { filters: [{ values: ['10'] }] } }
    const map = paramMapFromArmArgs({
      path: '/items?page=2',
      method: 'POST',
      body: JSON.stringify(filter),
    })
    assert.equal(map.page, '2')
    assert.equal(map['body:query.filters[0].values[0]'], '10')
    const form = paramMapFromArmArgs({
      path: '/items',
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'id=7&id=8',
    })
    assert.equal(form['body:id'], '8')
  })
})
