/**
 * Minted-bucket static-literal witness (`attestSignedUrlHandler(repoRoot, handlerRef, mintedBucket)`): the host derives
 * the bucket from the wire-minted URL with the kernel's own parse (`mintedStorageBucketOf`) and attests
 * `allowedBuckets: [mintedBucket]` only when that exact string is a static literal of the cited handler body (or a
 * standalone use of a single-bound same-file constant). Arbitrary presign SDK spellings attest; every clean twin
 * (different, interpolated, composed, reassigned, shadowed, or dynamic bucket) yields NO witness.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  attestSignedUrlHandler,
  mintedStorageBucketOf,
} from '../src/server/verify/inline/signed-url-handler-witness.ts'

const BUCKET = 'acme-uploads'

function repoWith(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'minted-bucket-witness-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

const lines = (...ls: readonly string[]): string => `${ls.join('\n')}\n`

describe('mintedStorageBucketOf (kernel URL parse)', () => {
  it('derives virtual-host and path-style buckets, failing closed on non-storage URLs', () => {
    const sig = '?X-Amz-Signature=abc&X-Amz-SignedHeaders=host'
    assert.deepEqual(
      mintedStorageBucketOf(` https://${BUCKET}.s3.us-east-1.amazonaws.com/u/report.bin${sig} `),
      { kind: 'derived', provider: 'aws_s3', bucket: BUCKET, objectKey: 'u/report.bin' },
    )
    assert.deepEqual(mintedStorageBucketOf(`https://storage.googleapis.com/${BUCKET}/k.bin`), {
      kind: 'derived',
      provider: 'gcs',
      bucket: BUCKET,
      objectKey: 'k.bin',
    })
    const reasons = [
      'not a url',
      `http://${BUCKET}.s3.amazonaws.com/k`,
      `https://user:pw@${BUCKET}.s3.amazonaws.com/k`,
      'https://uploads.example.test/acme-uploads/k',
    ].map(u => {
      const m = mintedStorageBucketOf(u)
      return m.kind === 'underivable' ? m.reason : `derived:${m.bucket}`
    })
    assert.deepEqual(reasons, [
      'minted_url_unparseable',
      'minted_url_unsafe_components',
      'minted_url_unsafe_components',
      'minted_url_non_cloud_storage_host',
    ])
  })
})

describe('minted-bucket static-literal witness', () => {
  it('attests arbitrary presign SDK spellings when the minted bucket is a static literal / sole constant', t => {
    const root = repoWith(t, {
      'src/links.ts': lines(
        'export async function mintWritableLink(req) {',
        `  return vault.signedWriteLink({ target: '${BUCKET}', path: req.body.name, ttl: 600 })`,
        '}',
      ),
      'app/Links.kt': lines(
        `private const val BLOB_STORE = "${BUCKET}"`,
        'class Links(private val blobs: BlobSigner) {',
        '  fun mintLink(key: String): String {',
        '    return blobs.sign(container = BLOB_STORE, key)',
        '  }',
        '}',
      ),
      'app/links.py': lines(
        'def mint_link(key):',
        `    store = '${BUCKET}'`,
        '    return signer.writable(store, key)',
      ),
    })
    for (const ref of [
      'src/links.ts#mintWritableLink',
      'app/Links.kt#mintLink',
      'app/links.py#mint_link',
    ]) {
      const att = attestSignedUrlHandler(root, ref, BUCKET)
      assert.equal(att.attested, true, `${ref}: ${JSON.stringify(att)}`)
      if (att.attested) {
        assert.deepEqual(att.witness.allowedBuckets, [BUCKET])
        assert.equal(att.witness.missingSizeBoundInSource, true)
      }
    }
  })

  it('clean twins: different, interpolated, composed, reassigned, shadowed, or dynamic buckets never attest', t => {
    const handler = (name: string, body: string): string =>
      lines(`def ${name}(key):`, `    ${body}`, '    return s3.presign(Bucket=bucket, Key=key)')
    const root = repoWith(t, {
      'app/twins.py': [
        "OTHER = 'acme-archive'",
        `REBOUND = '${BUCKET}'`,
        "REBOUND = os.environ['UPLOAD_BUCKET']",
        `SHADOWED = '${BUCKET}'`,
        handler('different', "bucket = 'acme-archive'"),
        handler('different_const', 'bucket = OTHER'),
        handler('interpolated', `bucket = f'${BUCKET}'`),
        handler('composed_suffix', `bucket = '${BUCKET}' + key`),
        handler('composed_prefix', `bucket = key + '${BUCKET}'`),
        handler('formatted', `bucket = '${BUCKET}'.format(key)`),
        handler('rebound_const', 'bucket = REBOUND'),
        handler('dynamic', "bucket = request.args['bucket']"),
        handler('env_default', `bucket = os.environ.get('B') or '${BUCKET}'`),
        handler('ternary', `bucket = 'acme-archive' if key else '${BUCKET}'`),
        handler('compared', `bucket = key if key == '${BUCKET}' else None`),
        handler('dict_key', `bucket = LOOKUP['${BUCKET}']`),
        lines(
          'def rebound_local(key):',
          `    bucket = '${BUCKET}'`,
          "    bucket = request.args['bucket']",
          '    return s3.presign(Bucket=bucket, Key=key)',
        ),
        lines('def shadowed(SHADOWED, key):', '    return s3.presign(Bucket=SHADOWED, Key=key)'),
        lines(
          'def commented(key):',
          `    # Bucket='${BUCKET}'`,
          '    return s3.presign(Bucket=request.args["b"], Key=key)',
          '',
          'def sibling():',
          `    return s3.presign(Bucket='${BUCKET}')`,
        ),
      ].join('\n'),
      'src/twins.ts': lines(
        'export function ternary(req) {',
        `  return store.sign({ bucket: req.prod ? 'acme-archive' : '${BUCKET}' })`,
        '}',
        'export function fallback(req) {',
        `  return store.sign({ bucket: process.env.BUCKET || '${BUCKET}' })`,
        '}',
        'export function templated(req) {',
        `  return store.sign({ bucket: \`${BUCKET}\${req.query.suffix}\` })`,
        '}',
      ),
    })
    const twins = [
      ...[
        'different',
        'different_const',
        'interpolated',
        'composed_suffix',
        'composed_prefix',
        'formatted',
        'rebound_const',
        'dynamic',
        'env_default',
        'ternary',
        'compared',
        'dict_key',
        'rebound_local',
        'shadowed',
        'commented',
      ].map(s => `app/twins.py#${s}`),
      'src/twins.ts#ternary',
      'src/twins.ts#fallback',
      'src/twins.ts#templated',
    ]
    for (const ref of twins) {
      assert.deepEqual(
        attestSignedUrlHandler(root, ref, BUCKET),
        { attested: false, gap: 'bucket', reason: 'minted_bucket_not_static_in_handler' },
        ref,
      )
    }
    // Positive control over the same file: the sibling holding the literal itself attests.
    assert.equal(attestSignedUrlHandler(root, 'app/twins.py#sibling', BUCKET).attested, true)
  })

  it('fails closed on ambiguous minting declarations but skips a call-free interface signature', t => {
    const root = repoWith(t, {
      'app/dupe.py': lines(
        'def mint(key):',
        `    return s3.presign(Bucket='${BUCKET}', Key=key)`,
        'if mint(token):',
        '    audit.log(1)',
      ),
      'src/svc.ts': lines(
        'interface Minter {',
        '  mint: (key: string) => Promise<string>',
        '}',
        'export const mint = async (key: string) =>',
        `  store.sign({ bucket: '${BUCKET}', key })`,
      ),
    })
    assert.deepEqual(attestSignedUrlHandler(root, 'app/dupe.py#mint', BUCKET), {
      attested: false,
      gap: 'custody',
      reason: 'handler_symbol_ambiguous',
    })
    assert.equal(attestSignedUrlHandler(root, 'src/svc.ts#mint', BUCKET).attested, true)
    assert.deepEqual(attestSignedUrlHandler(root, 'src/svc.ts#mint', ''), {
      attested: false,
      gap: 'custody',
      reason: 'minted_bucket_missing',
    })
  })
})
