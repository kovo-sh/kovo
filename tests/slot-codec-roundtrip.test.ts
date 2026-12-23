/**
 * `SlotTree` envelope decode pins (Council 8 Wave 2): every slot of all 6+ wire formats is addressed by one path and
 * carries its wire value:
 *   1. application/json (objects, arrays, nested scalars, path + query + body)
 *   2. application/x-www-form-urlencoded (key order, duplicates, special chars)
 *   3. boundary-preserving multipart/form-data (quoted/unquoted boundaries, CRLF/LF, file parts, JSON parts)
 *   4. GraphQL JSON (single, batched, GET variables, inline args) & GraphQL Raw (application/graphql)
 *   5. Next.js Flight Array & Next.js Flight Multipart ($ACTION_* control parts, $K* / $undefined sentinels)
 *   6. tRPC SuperJSON & Batch (GET/POST, numeric object & array batches, meta preservation)
 * Plus non-kernel boundary verification.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  decodeWireEnvelope,
  type SlotTree,
  type SlotValue,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'

/** Decode `req`: its path stays verbatim and `slotPath` addresses exactly `value`. */
function decodesSlot(req: WireEnvelopeInput, slotPath: string, value: SlotValue): SlotTree {
  const tree = decodeWireEnvelope(req)
  assert.equal(tree.path, req.path, `path drifted for ${tree.format}`)
  assert.ok(
    tree.nodes.has(slotPath),
    `expected slot "${slotPath}" in ${tree.format} tree; got [${[...tree.nodes.keys()].join(', ')}]`,
  )
  assert.equal(tree.nodes.get(slotPath)?.value, value, `slot "${slotPath}" in ${tree.format}`)
  assert.equal(new Set(tree.leaves.map(l => l.path)).size, tree.leaves.length, 'unique leaf paths')
  return tree
}

test('1: application/json — nested objects, arrays, path segments, and query params', () => {
  const prettyBody =
    '{\n  "id": "doc_a_1001",\n  "nested": {\n    "projectId": "proj_a_1",\n    "count": 3,\n    "active": true\n  },\n  "tags": ["alpha", "beta"]\n}'
  const req: WireEnvelopeInput = {
    method: 'PATCH',
    path: '/api/v1/workspaces/ws_100/docs/doc_a_1001?expand=owner&rev=2',
    pathTemplate: '/api/v1/workspaces/:workspaceId/docs/:docId',
    headers: { 'Content-Type': 'application/json; charset=utf-8', Accept: 'application/json' },
    body: prettyBody,
  }

  const before = decodesSlot(req, 'body.nested.projectId', 'proj_a_1')
  assert.equal(before.format, 'json')
  decodesSlot(req, 'body.nested.count', 3)
  decodesSlot(req, 'body.tags.1', 'beta')
  decodesSlot(req, 'path.5', 'doc_a_1001')
  decodesSlot(req, 'query.expand', 'owner')
})

test('2: application/x-www-form-urlencoded — decoded pairs and duplicate keys', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/projects/update',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'csrf=tok%2F123&projectId=proj_a_1001&title=Hello+World&tag=one&tag=two',
  }

  const form = decodesSlot(req, 'body.projectId', 'proj_a_1001')
  assert.equal(form.format, 'form-urlencoded')

  // Duplicate key addressing (`body.tag[1]`).
  decodesSlot(req, 'body.tag[1]', 'two')
})

test('3: multipart/form-data — text, JSON and file parts (CRLF, LF, quoted boundary, file part, JSON part)', () => {
  const boundary = '----KovoBoundary987654321'
  const crlfBody = [
    `--${boundary}`,
    'Content-Disposition: form-data; name="organizationId"',
    '',
    'org_a_1001',
    `--${boundary}`,
    'Content-Disposition: form-data; name="metadata"',
    'Content-Type: application/json',
    '',
    '{"projectId":"proj_a_1001","visibility":"private"}',
    `--${boundary}`,
    'Content-Disposition: form-data; name="avatar"; filename="logo.png"',
    'Content-Type: image/png',
    'X-Custom-Header: keep-me',
    '',
    'PNG_BINARY_PLACEHOLDER_BYTES',
    `--${boundary}--`,
    '',
  ].join('\r\n')

  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/upload',
    headers: {
      'Content-Type': `multipart/form-data; boundary="${boundary}"`,
      'Content-Length': String(crlfBody.length),
    },
    body: crlfBody,
  }

  decodesSlot(req, 'body.organizationId', 'org_a_1001')

  decodesSlot(req, 'body.metadata.projectId', 'proj_a_1001')

  // LF-only multipart with preamble & epilogue.
  const lfBoundary = 'simpleBoundary42'
  const lfBody = `preamble-note\n--${lfBoundary}\nContent-Disposition: form-data; name="id"\n\nitem_1\n--${lfBoundary}--\nepilogue-note`
  decodesSlot(
    {
      method: 'POST',
      path: '/upload',
      headers: { 'content-type': `multipart/form-data; boundary=${lfBoundary}` },
      body: lfBody,
    },
    'body.id',
    'item_1',
  )
})

test('4: GraphQL JSON (single, batched, GET, inline args) & GraphQL Raw — variables and inline literals', () => {
  // 4a: GraphQL JSON single with nested variables & extensions
  const gqlSingle: WireEnvelopeInput = {
    method: 'POST',
    path: '/graphql',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      operationName: 'GetDoc',
      query: 'query GetDoc($input: DocInput!) { document(input: $input) { id title } }',
      variables: { input: { id: 'doc_a_1001', includeAudit: false } },
      extensions: { persistedQuery: { version: 1, sha256Hash: 'abc123' } },
    }),
  }
  decodesSlot(gqlSingle, 'body.variables.input.id', 'doc_a_1001')

  // 4b: GraphQL JSON batched array
  const gqlBatch: WireEnvelopeInput = {
    method: 'POST',
    path: '/graphql',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([
      {
        operationName: 'Op0',
        query: 'query Op0($id: ID!) { doc(id: $id) { id } }',
        variables: { id: 'doc_0' },
      },
      {
        operationName: 'Op1',
        query: 'query Op1($id: ID!) { doc(id: $id) { id } }',
        variables: { id: 'doc_1' },
      },
    ]),
  }
  decodesSlot(gqlBatch, 'body.1.variables.id', 'doc_1')

  // 4c: GraphQL GET with variables
  const gqlGet: WireEnvelopeInput = {
    method: 'GET',
    path: `/graphql?operationName=GetDoc&query=${encodeURIComponent('query GetDoc($id: ID!) { doc(id: $id) { id } }')}&variables=${encodeURIComponent(JSON.stringify({ id: 'doc_a_1' }))}`,
    headers: { Accept: 'application/json' },
  }
  decodesSlot(gqlGet, 'query.variables.id', 'doc_a_1')

  // 4d: GraphQL Raw (`application/graphql`) with comments and a nested input object
  const rawDoc = [
    '# Lookup document by inline filter',
    'query InspectDoc {',
    '  doc: document(input: { id: "doc_short", limit: 10 }, includeArchived: false) {',
    '    id',
    '    title',
    '  }',
    '}',
  ].join('\n')
  const gqlRaw: WireEnvelopeInput = {
    method: 'POST',
    path: '/graphql',
    headers: { 'Content-Type': 'application/graphql' },
    body: rawDoc,
  }
  const before = decodesSlot(gqlRaw, 'body.args.input.id', 'doc_short')
  assert.equal(before.format, 'graphql-raw')
})

test('5: Next.js Flight Array & Next.js Flight Multipart — data slots beside $ACTION_*, $K* and $undefined', () => {
  const actionId = '40a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9'

  // 5a: Next.js Flight Array
  const flightArrReq: WireEnvelopeInput = {
    method: 'POST',
    path: '/dashboard/settings',
    headers: {
      'Next-Action': actionId,
      Accept: 'text/x-component',
      'Content-Type': 'text/plain;charset=UTF-8',
    },
    body: JSON.stringify([
      'doc_a_1001',
      { projectId: 'proj_a_1', mode: 'edit' },
      '$undefined',
      '$K1',
    ]),
  }
  const arrTree = decodesSlot(flightArrReq, 'body.1.projectId', 'proj_a_1')
  assert.equal(arrTree.format, 'next-flight-array')
  assert.equal(arrTree.nodes.get('body.2')?.meta?.flightSentinel, true)
  assert.equal(arrTree.nodes.get('body.3')?.meta?.flightSentinel, true)

  // 5b: Next.js Flight Multipart
  const boundary = '----WebKitFormBoundaryFlightTest777'
  const flightMpBody = [
    `--${boundary}`,
    `Content-Disposition: form-data; name="1_$ACTION_ID_${actionId}"`,
    '',
    '',
    `--${boundary}`,
    'Content-Disposition: form-data; name="1_projectId"',
    '',
    'proj_a_1001',
    `--${boundary}`,
    'Content-Disposition: form-data; name="1_title"',
    '',
    'Quarterly Plan',
    `--${boundary}`,
    'Content-Disposition: form-data; name="0"',
    '',
    '[{"docId":"doc_a_1001"},"$K1"]',
    `--${boundary}--`,
    '',
  ].join('\r\n')
  const flightMpReq: WireEnvelopeInput = {
    method: 'POST',
    path: '/dashboard/projects',
    headers: {
      'Next-Action': actionId,
      Accept: 'text/x-component',
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
    },
    body: flightMpBody,
  }

  const mpTree = decodesSlot(flightMpReq, 'body.1_projectId', 'proj_a_1001')
  assert.equal(mpTree.format, 'next-flight-multipart')
  assert.equal(mpTree.nodes.get(`body.1_$ACTION_ID_${actionId}`)?.mutable, false)
  assert.equal(mpTree.nodes.get('body.1_projectId')?.meta?.logicalFieldName, 'projectId')

  // Nested JSON inside Flight part "0".
  decodesSlot(flightMpReq, 'body.0.0.docId', 'doc_a_1001')
})

test('6: tRPC SuperJSON & Batch (GET & POST, object & array batches) — json leaves by batch index, meta never a slot', () => {
  // 6a: tRPC POST SuperJSON with `meta`
  const trpcSuper: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/trpc/document.update',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      json: { id: 'doc_a_1001', title: 'Secret', createdAt: '2026-01-01T00:00:00.000Z' },
      meta: { values: { createdAt: ['Date'] } },
    }),
  }
  const superTree = decodesSlot(trpcSuper, 'body.json.id', 'doc_a_1001')
  assert.equal(superTree.format, 'trpc-superjson')
  // SuperJSON `meta` must never be exposed as a mutable user slot.
  assert.equal(
    superTree.leaves.some(l => l.path.includes('.meta')),
    false,
  )

  // 6b: tRPC GET batch=1 with object indices "0" and "1"
  const batchPayload = {
    '0': { json: { id: 'doc_a_1001' }, meta: { values: { at: ['Date'] } } },
    '1': { json: { id: 'doc_a_2002', mode: 'summary' } },
  }
  const trpcGetBatch: WireEnvelopeInput = {
    method: 'GET',
    path: `/api/trpc/doc.get,doc.summary?batch=1&input=${encodeURIComponent(JSON.stringify(batchPayload))}`,
    headers: { Accept: 'application/json' },
  }
  const batchTree = decodesSlot(trpcGetBatch, 'query.input.1.json.id', 'doc_a_2002')
  assert.equal(batchTree.format, 'trpc-batch')

  // 6c: tRPC POST array batch
  const trpcArrBatch: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/trpc/doc.get,doc.meta?batch=1',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([{ json: { id: 'doc_0' } }, { json: { id: 'doc_1' } }]),
  }
  decodesSlot(trpcArrBatch, 'body.0.json.id', 'doc_0')
})

test('7: a file upload part and a Flight $ACTION_ control part are framing, never data leaves', () => {
  const fileTree = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=b1' },
    body: '--b1\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nhello\r\n--b1--\r\n',
  })
  const flightTree = decodeWireEnvelope({
    method: 'POST',
    path: '/dash',
    headers: { 'next-action': 'abc', 'content-type': 'multipart/form-data; boundary=b2' },
    body: '--b2\r\nContent-Disposition: form-data; name="1_$ACTION_ID_abc"\r\n\r\n\r\n--b2--\r\n',
  })
  for (const [tree, path] of [
    [fileTree, 'body.file'],
    [flightTree, 'body.1_$ACTION_ID_abc'],
  ] as const) {
    assert.equal(tree.nodes.get(path)?.mutable, false, path)
    assert.ok(!tree.leaves.some(l => l.path === path), path)
  }
})

test('9: non-kernel isolation — slot-codec.ts is absent from kernel manifest and never imported by src/server/kernel/*', () => {
  const root = process.cwd()
  const manifest = JSON.parse(
    readFileSync(join(root, 'scripts', 'kernel-manifest.json'), 'utf8'),
  ) as { files: string[] }
  assert.equal(
    manifest.files.includes('src/server/protocol/slot-codec.ts'),
    false,
    'slot-codec.ts must stay strictly non-kernel',
  )

  const walk = (dir: string): string[] => {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) out.push(...walk(full))
      else if (entry.isFile() && entry.name.endsWith('.ts')) out.push(full)
    }
    return out
  }
  for (const file of walk(join(root, 'src', 'server', 'kernel'))) {
    const src = readFileSync(file, 'utf8')
    // Match only the non-kernel module (`protocol/slot-codec` or a bare `/slot-codec` specifier);
    // the kernel sibling `entity-slot-codec.ts` is a distinct, kernel-pure module.
    assert.equal(
      /(?:^|[^-\w])slot-codec(?:\.ts)?['"]/m.test(src) || src.includes('protocol/slot-codec'),
      false,
      `kernel file ${file} must never import slot-codec`,
    )
  }
})
