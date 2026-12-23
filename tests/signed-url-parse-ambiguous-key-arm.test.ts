// @kernel @fixes kernel-r305-opus56-a1-kernel-8f2980fdf8ba-p0-acd94d0fbd kernel-r305-opus56-a1-kernel-8f2980fdf8ba-p0-b7ecdce3df
/**
 * R3-05 P0 fix-forward: `parseSignedCloudUrl` refuses a signed cloud URL whose raw object key carries a `.` / `..`
 * segment (an opaque key is never read through the WHATWG dot collapse). The extraction then silently DROPPED that
 * URL, which is fail-closed on the probe arm but fail-OPEN on a negative control: the control loses the very URL it
 * vetoes with.
 *   - `unauth_write_mint`: a 401 control minting a dot-segment signed URL skipped `signed_url_control_minted`;
 *   - `key_traversal`: a control URL granting the probe's (collapsed) directory no longer covered the probe URL, so a
 *     probe inside the granted prefix read as a `parent_prefix_escape`.
 * `readSignedCloudUrl` now types the reading (`signed` | `ambiguous_dot_segment_key` | `not_signed`) and any arm
 * carrying an ambiguous signed URL rejects `signed_url_ambiguous_key`. Clean twins (plain keys) keep confirming.
 * Closed loop: clean-twin Family P (`scripts/lib/clean-twin-mutators-r305-signed-url.mts`) reproduces both P0s.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-o56-a1-dot-segment-control-3f1861320b2f-fp.json`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { extractSignedCloudUrls } from '../src/server/kernel/support/signed-url-exchange.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'
import {
  parseSignedCloudUrl,
  readSignedCloudUrl,
} from '../src/server/kernel/support/signed-url-parse.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-o56-a1-dot-segment-control-3f1861320b2f-fp'
const sig = (seed: string) => createHash('sha256').update(seed).digest('hex')

// --- unauth_write_mint: anonymous 401 control vs anonymous 2xx write mint ----------------------------------------------
const ORIGIN = 'https://upload-app.example.test'
const azure = (path: string, seed: string) =>
  `https://acct3f18.blob.core.windows.net${path}?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${sig(seed)}`
const unauth = (controlBody: Record<string, unknown>) => {
  const arm = (status: number, body: unknown): SignedUrlMintExchange => ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status,
    requestBody: '{"filename":"report.json"}',
    responseBody: JSON.stringify(body),
  })
  return {
    control: arm(401, controlBody),
    probe: arm(200, { uploadUrl: azure('/uploads/report.json', 'probe') }),
  }
}

// --- key_traversal: same-persona 2xx control vs 2xx traversal probe -----------------------------------------------------
const gcs = (key: string, seed: string) =>
  `https://storage.googleapis.com/media-bucket/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
  `&X-Goog-Credential=svc%2F20261211%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261211T000000Z` +
  `&X-Goog-Expires=300&X-Goog-SignedHeaders=host&X-Goog-Signature=${sig(seed)}`
const presign = (filename: string, body: Record<string, unknown>): SignedUrlMintExchange => ({
  origin: 'https://media-app.example.test',
  method: 'POST',
  pathAndQuery: '/api/v1/media/presign',
  status: 200,
  actorHandle: 'member_a',
  requestBody: JSON.stringify({ filename }),
  responseBody: JSON.stringify(body),
})
const traversal = (controlBody: Record<string, unknown>) => ({
  control: presign('avatar.png', controlBody),
  probe: presign('../shared/escape.png', { uploadUrl: gcs('uploads/shared/escape.png', 'prb') }),
  variant: 'key_traversal' as const,
})

describe('signed_url_mint: an ambiguous dot-segment signed URL poisons the arm (@kernel)', () => {
  it('readSignedCloudUrl types the dot-segment reading; parseSignedCloudUrl keeps refusing it', () => {
    const dotted = azure('/uploads/tmp/../report.json', 'ctl')
    assert.deepEqual(readSignedCloudUrl(dotted), {
      kind: 'ambiguous_dot_segment_key',
      rawUrl: dotted,
    })
    assert.equal(parseSignedCloudUrl(dotted), null)
    assert.equal(readSignedCloudUrl(azure('/uploads/report.json', 'ctl')).kind, 'signed')
    // Not a signed cloud URL at all (no signature): never ambiguous, whatever its path.
    assert.equal(readSignedCloudUrl('https://docs.example.test/a/../b').kind, 'not_signed')
    const ex = extractSignedCloudUrls(unauth({ url: dotted }).control)
    assert.deepEqual([ex.urls.length, ex.ambiguousKeyUrls], [0, [dotted]])
  })

  it('P0 acd94d0fbd FP: a 401 control minting a dot-segment signed URL rejects', () => {
    for (const path of ['/uploads/tmp/../report.json', '/uploads/%2e/report.json']) {
      const v = assessSignedUrlMintDifferential(unauth({ url: azure(path, 'ctl') }))
      assert.equal(v.confirmed, false, `${path}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'signed_url_ambiguous_key', path)
      assert.equal(v.evidence.ambiguousArm, 'control')
    }
  })

  it('P0 b7ecdce3df FP: a control URL granting the probe directory through a dot segment rejects', () => {
    const body = {
      uploadUrl: gcs('uploads/u-41/avatar.png', 'ctl'),
      sharedUrl: gcs('uploads/u-41/../shared/avatar.png', 'ctl-shared'),
    }
    for (const variant of ['key_traversal', undefined] as const) {
      const v = assessSignedUrlMintDifferential({ ...traversal(body), variant })
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'signed_url_ambiguous_key')
    }
    // Probe and ablation arms fail closed the same way.
    const probeDotted = assessSignedUrlMintDifferential({
      ...traversal({ uploadUrl: gcs('uploads/u-41/avatar.png', 'ctl') }),
      probe: presign('../shared/escape.png', {
        uploadUrl: gcs('uploads/shared/escape.png', 'prb'),
        alt: gcs('uploads/./shared/escape.png', 'prb-alt'),
      }),
    })
    assert.equal(probeDotted.rejectedBy, 'signed_url_ambiguous_key')
    assert.equal(probeDotted.evidence.ambiguousArm, 'probe')
  })

  it('clean twins: plain keys keep confirming both variants', () => {
    const u = assessSignedUrlMintDifferential(unauth({ error: 'unauthorized' }))
    assert.equal(u.confirmed, true, u.reason)
    assert.equal(u.variant, 'unauth_write_mint')
    const t = assessSignedUrlMintDifferential(
      traversal({ uploadUrl: gcs('uploads/u-41/avatar.png', 'ctl') }),
    )
    assert.equal(t.confirmed, true, t.reason)
    assert.equal(t.evidence.escapeKind, 'parent_prefix_escape')
    // A `..` inside one segment is a plain key, not a dot segment.
    const inSeg = assessSignedUrlMintDifferential(
      unauth({ error: 'unauthorized', doc: azure('/docs/v1..2/x.json', 'ctl') }),
    )
    assert.equal(inSeg.rejectedBy, 'signed_url_control_minted')
  })

  it('pins the rejecting FP corpus case', () => {
    const corpus = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
    ) as { id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/support/signed-url-parse.ts'))
  })
})

describe('clean-twin Family P: dot-segment signed URL in a negative control (@kernel)', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_p_signed_url_key_reading',
  )
  const seeds: readonly FuzzSubject[] = [
    { kind: 'oracle_input', oracle: 'signed_url_mint', input: unauth({ error: 'unauthorized' }) },
    {
      kind: 'oracle_input',
      oracle: 'signed_url_mint',
      input: traversal({ uploadUrl: gcs('uploads/u-41/avatar.png', 'ctl') }),
    },
  ]

  it('registers both control variants over confirming seeds', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), [
      'auth_denied_control',
      'signed_2xx_control',
    ])
    for (const s of seeds) assert.equal(evaluateFuzzSubject(s).confirmed, true)
  })

  for (const p of points) {
    it(`${p.variant}: every applicable seed's mutant rejects signed_url_ambiguous_key`, () => {
      const mutants = seeds.flatMap(s => {
        const r = p.mutate(s)
        return r.applied ? [r.mutated] : []
      })
      assert.equal(mutants.length, 1, `${p.variant} must apply to exactly one seed`)
      for (const m of mutants) {
        const v = evaluateFuzzSubject(m)
        assert.equal(v.confirmed, false, `${p.variant} mutant confirms`)
        assert.equal(v.rejectedBy, 'signed_url_ambiguous_key')
      }
    })
  }

  it('skips a subject that is not a signed_url_mint oracle input, with a reason', () => {
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: {} })
      assert.equal(r.applied, false)
      if (!r.applied) assert.ok(r.reason.length > 0)
    }
  })
})
