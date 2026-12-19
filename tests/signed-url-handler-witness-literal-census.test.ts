/**
 * Signed-URL handler witness without SDK vocabulary: `attestSignedUrlHandler` attests the cited handler's static literal
 * census (grammar only), so container-style naming and custom mint wrappers that take the bucket positionally attest
 * their in-body literal, while dynamic twins (reassigned, shadowed, interpolated, composed, sibling-only) never enter it.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { attestSignedUrlHandler } from '../src/server/verify/inline/signed-url-handler-witness.ts'

function repoWith(t: TestContext, files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'signed-url-census-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${body.join('\n')}\n`)
  }
  return root
}

function censusOf(root: string, ref: string, bucket: string): readonly string[] {
  const att = attestSignedUrlHandler(root, ref, bucket)
  assert.equal(att.attested, true, `${ref}: ${JSON.stringify(att)}`)
  return att.attested ? [...att.witness.allowedBuckets].sort() : []
}

function gapOf(root: string, ref: string, bucket: string): string {
  const att = attestSignedUrlHandler(root, ref, bucket)
  return att.attested ? 'attested' : att.gap
}

describe('signed-URL handler literal census', () => {
  it('attests container-style and positional-wrapper buckets (no SDK name table)', t => {
    const root = repoWith(t, {
      'app/blobs.py': [
        'def mint_blob_link(key):',
        '    client = service.get_container_client("az-uploads")',
        '    return client.get_blob_client(key).url',
      ],
      'app/sas.py': [
        'def mint_sas(key):',
        '    return generate_blob_sas(account, container_name="az-sas", blob_name=key)',
      ],
      'src/tickets.ts': [
        "const STORE = 'ws-tickets'",
        'export async function issue(key: string) {',
        '  return mintTicket(STORE, key)',
        '}',
      ],
    })
    assert.deepEqual(censusOf(root, 'app/blobs.py#mint_blob_link', 'az-uploads'), ['az-uploads'])
    assert.deepEqual(censusOf(root, 'app/sas.py#mint_sas', 'az-sas'), ['az-sas'])
    assert.deepEqual(censusOf(root, 'src/tickets.ts#issue', 'ws-tickets'), ['ws-tickets'])
  })

  it('keeps dynamic buckets out: reassigned, shadowed, interpolated, composed, sibling-only', t => {
    const root = repoWith(t, {
      'src/dyn.ts': [
        "let ROTATING = 'rot-a'",
        "ROTATING = 'rot-b'",
        "const FIXED = 'fixed-bucket'",
        'export function reassigned(key) {',
        '  return mintTicket(ROTATING, key)',
        '}',
        'export function shadowed(FIXED, key) {',
        '  return mintTicket(FIXED, key)',
        '}',
        'export function interpolated(tenant, key) {',
        '  return mintTicket(`${tenant}-uploads`, key)',
        '}',
        'export function composed(tenant, key) {',
        "  return mintTicket('pre-' + tenant, key)",
        '}',
        'export function sibling() {',
        "  return { target: 'sibling-only' }",
        '}',
      ],
    })
    const cases = [
      ['reassigned', 'rot-a'],
      ['reassigned', 'rot-b'],
      ['shadowed', 'fixed-bucket'],
      ['interpolated', 'acme-uploads'],
      ['composed', 'pre-'],
      ['composed', 'sibling-only'],
    ] as const
    for (const [symbol, bucket] of cases)
      assert.equal(gapOf(root, `src/dyn.ts#${symbol}`, bucket), 'bucket', `${symbol}/${bucket}`)
  })
})
