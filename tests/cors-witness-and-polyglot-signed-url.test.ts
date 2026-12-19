/**
 * Signed-URL handler attestation across languages (`attestSignedUrlHandler`): one grammar-only charCode scanner locates
 * the cited declaration in any language and attests the host-derived minted bucket only as a static literal of its body.
 * Spoofed / missing symbols, call-site mentions, and files outside the mounted repo fail closed. The CORS `header_contract` browser-witness gap stays pinned in
 * `tests/na-t1-file-authsm-header.test.ts` (no host-captured cross-origin read witness exists to forward).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { attestSignedUrlHandler } from '../src/server/verify/inline/signed-url-handler-witness.ts'

function repoWith(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'polyglot-presign-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

function attestedBuckets(root: string, ref: string, bucket: string): readonly string[] {
  const att = attestSignedUrlHandler(root, ref, bucket)
  assert.equal(att.attested, true, `${ref}: ${JSON.stringify(att)}`)
  if (!att.attested) return []
  assert.equal(att.witness.missingSizeBoundInSource, true)
  assert.equal(
    att.witness.handlerSymbol,
    ref.slice(Math.max(ref.lastIndexOf('#'), ref.lastIndexOf(':')) + 1),
  )
  return [...att.witness.allowedBuckets].sort()
}

const reasonOf = (root: string, ref: string, bucket = 'py-uploads'): string => {
  const att = attestSignedUrlHandler(root, ref, bucket)
  assert.equal(att.attested, false, `${ref} must not attest: ${JSON.stringify(att)}`)
  return att.attested ? '' : att.reason
}

const PYTHON = [
  'import boto3',
  "UPLOAD_BUCKET = 'py-uploads'",
  '',
  '# def create_upload_url(): a comment mention is not a declaration',
  'class Uploads:',
  '    def other(self):',
  "        return self.create_upload_url(key='x')",
  '',
  '    def create_upload_url(self, key: str) -> dict:',
  '        """Presign a PUT for `key` (docstring holds def spoof(): too)."""',
  "        client = boto3.client('s3')",
  '        return client.generate_presigned_url(',
  "            'put_object',",
  "            Params={'Bucket': UPLOAD_BUCKET, 'Key': key},",
  '        )',
  '',
  '    def after(self):',
  "        return {'Bucket': 'not-in-handler'}",
  '',
  'def idle():',
  '    return 1',
  '',
].join('\n')

const GO = [
  'package uploads',
  '',
  'const presignBucket = "go-uploads"',
  '',
  'func (h *Handler) HandlePresign(w http.ResponseWriter, r *http.Request) {',
  '\treq, _ := h.client.PresignPutObject(ctx, &s3.PutObjectInput{',
  '\t\tBucket: aws.String(presignBucket),',
  '\t\tKey:    aws.String(r.URL.Query().Get("key")),',
  '\t})',
  '\tjson.NewEncoder(w).Encode(map[string]string{"url": req.URL})',
  '}',
  '',
  'func Other() { _ = map[string]string{"Bucket": "not-in-handler"} }',
  '',
].join('\n')

const RUBY = [
  'class UploadsController < ApplicationController',
  '  def index',
  '    presign',
  '  end',
  '',
  '  def presign',
  "    bucket = Aws::S3::Resource.new.bucket('rb-uploads')",
  '    obj = bucket.object(params[:key])',
  '    render json: { url: obj.presigned_url(:put), note: "#{params[:key]}" }',
  '  end',
  '',
  '  def later',
  "    s3.bucket('not-in-handler')",
  '  end',
  'end',
  '',
].join('\n')

describe('polyglot signed-URL handler attestation', () => {
  it('attests Python, Go, and Ruby handlers at the cited symbol with in-body literal buckets only', t => {
    const root = repoWith(t, {
      'app/uploads.py': PYTHON,
      'internal/uploads/handler.go': GO,
      'app/controllers/uploads_controller.rb': RUBY,
    })
    const py = 'app/uploads.py#create_upload_url'
    assert.deepEqual(attestedBuckets(root, py, 'py-uploads'), ['py-uploads'])
    const go = 'internal/uploads/handler.go#HandlePresign'
    assert.deepEqual(attestedBuckets(root, go, 'go-uploads'), ['go-uploads'])
    const rb = 'app/controllers/uploads_controller.rb:presign'
    assert.deepEqual(attestedBuckets(root, rb, 'rb-uploads'), ['rb-uploads'])
    assert.equal(reasonOf(root, 'app/uploads.py#idle'), 'handler_mint_call_not_found')
    // A literal that lives only in a sibling function never attests the cited handler.
    for (const ref of [py, go, rb])
      assert.equal(reasonOf(root, ref, 'not-in-handler'), 'minted_bucket_not_static_in_handler')
  })

  it('attests Java, PHP, and Rust declarations (typed, keyword-led, lifetime ticks)', t => {
    const root = repoWith(t, {
      'src/main/java/Uploads.java': [
        'public class Uploads {',
        '  private static final String BUCKET = "java-uploads";',
        '  @PostMapping("/presign")',
        '  public ResponseEntity<Map<String, String>> presign(@RequestBody Req r) throws IOException',
        '  {',
        '    var put = PutObjectRequest.builder().bucket(BUCKET).key(r.key()).build();',
        '    return ResponseEntity.ok(Map.of("url", presigner.presignPutObject(put).url().toString()));',
        '  }',
        '  void caller() { presign(null); }',
        '}',
      ].join('\n'),
      'src/Uploads.php': [
        '<?php',
        "const PHP_BUCKET = 'php-uploads';",
        'class Uploads {',
        '  public function presign(Request $r) {',
        "    $cmd = $this->s3->getCommand('PutObject', ['Bucket' => PHP_BUCKET, 'Key' => $r->key]);",
        "    return $this->s3->createPresignedRequest($cmd, '+10 minutes');",
        '  }',
        '}',
      ].join('\n'),
      'src/uploads.rs': [
        'const RS_BUCKET: &str = "rs-uploads";',
        "pub async fn presign<'a>(key: &'a str, c: &Client) -> Result<String, Error> {",
        '    let req = c.put_object().bucket(RS_BUCKET).key(key).presigned(cfg()).await?;',
        "    let _tick = 'x';",
        '    Ok(req.uri().to_string())',
        '}',
      ].join('\n'),
    })
    const java = 'src/main/java/Uploads.java#presign'
    assert.deepEqual(attestedBuckets(root, java, 'java-uploads'), ['java-uploads'])
    assert.deepEqual(attestedBuckets(root, 'src/Uploads.php#presign', 'php-uploads'), [
      'php-uploads',
    ])
    assert.deepEqual(attestedBuckets(root, 'src/uploads.rs#presign', 'rs-uploads'), ['rs-uploads'])
  })

  it('never takes an interpolated or composed string as a literal bucket', t => {
    const root = repoWith(t, {
      'app/presign.py': [
        'def mint(tenant, key):',
        "    return s3.generate_presigned_post(Bucket=f'acme-uploads', Key=key)",
        '',
        'def composed(tenant, key):',
        "    return s3.generate_presigned_post(Bucket='acme-uploads'.format(tenant), Key=key)",
      ].join('\n'),
    })
    for (const ref of ['app/presign.py#mint', 'app/presign.py#composed'])
      assert.equal(reasonOf(root, ref, 'acme-uploads'), 'minted_bucket_not_static_in_handler', ref)
  })

  it('fails closed on spoofed symbols: call sites, comments, strings, and absent names never attest', t => {
    const root = repoWith(t, {
      'app/uploads.py': PYTHON,
      'internal/uploads/handler.go': GO,
      'app/controllers/uploads_controller.rb': RUBY,
      'app/block_call.rb': [
        'def caller',
        "  return presign(1) { |u| u.bucket('spoof') }",
        'end',
        '',
      ].join('\n'),
    })
    for (const ref of [
      'app/uploads.py#spoof',
      'app/uploads.py#generate_presigned_url',
      'app/uploads.py#nope',
      'internal/uploads/handler.go#PresignPutObject',
      'internal/uploads/handler.go#Missing',
      'app/controllers/uploads_controller.rb#presigned_url',
      'app/uploads.py#create_upload_url()',
      'app/block_call.rb#presign',
    ])
      assert.equal(reasonOf(root, ref), 'handler_symbol_not_found', ref)
  })

  it('fails closed when the cited file leaves the mounted repo (traversal or symlink)', t => {
    const outside = repoWith(t, { 'secret/uploads.py': PYTHON })
    const root = repoWith(t, {})
    symlinkSync(join(outside, 'secret'), join(root, 'linked'))
    assert.equal(reasonOf(root, '../secret/uploads.py#create_upload_url'), 'handler_ref_invalid')
    assert.equal(reasonOf(root, 'linked/uploads.py#create_upload_url'), 'handler_file_outside_repo')
    assert.equal(reasonOf(root, 'app/missing.go#HandlePresign'), 'handler_file_unreadable')
  })

  it('scans TS / JS handlers with the same grammar (declarations, arrow bindings)', t => {
    const root = repoWith(t, {
      'src/routes/uploads.ts': [
        "const UPLOAD_BUCKET = 'ts-uploads'",
        'export async function createUploadUrl(req, storage) {',
        '  return storage.presign({ Bucket: UPLOAD_BUCKET, Key: req.body.filename })',
        '}',
      ].join('\n'),
      'src/routes/uploads.mjs': [
        'export const mint = (sb, key) => sb.storage.from("mjs-uploads").createSignedUploadUrl(key)',
      ].join('\n'),
    })
    const ts = 'src/routes/uploads.ts#createUploadUrl'
    assert.deepEqual(attestedBuckets(root, ts, 'ts-uploads'), ['ts-uploads'])
    assert.deepEqual(attestedBuckets(root, 'src/routes/uploads.mjs#mint', 'mjs-uploads'), [
      'mjs-uploads',
    ])
    assert.equal(reasonOf(root, 'src/routes/uploads.ts#absent'), 'handler_symbol_not_found')
  })
})
