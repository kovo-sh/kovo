/**
 * `scripts/docker-prod-smoke.sh` step 9b runs the PRODUCTION `kovo-run --prove` spine (in-process `CodingProveHost`
 * over the real in-process seam) instead of the legacy `VerifyRpcServer` warm verify pool. This test extracts the
 * exact `PROVE_SPINE_PROBE` the smoke hands `node -e` inside the container and runs it as a real child process (same
 * hardening flags, app root = this repo) against two loopback twins: the clean twin must be kernel-refuted with
 * recorded 200 exchanges (`KOVO_PROVE_SPINE_OK`), and a twin that evaluates the minted expression must make the
 * probe fail closed, so the smoke leg can never pass vacuously. The clean run must also report a non-zero activation
 * counter for every prove capability its script exercises.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  PROVE_SPINE_CAPABILITY_COUNTERS,
  proveSpineActivations,
} from '../scripts/lib/prove-spine-activation.mts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = readFileSync(join(ROOT, 'scripts', 'docker-prod-smoke.sh'), 'utf8')
const PROBE = /^ {2}PROVE_SPINE_PROBE='\n([\s\S]*?)\n {2}'\n/m.exec(SCRIPT)?.[1] ?? ''
const HARDENING = /^NODE_HARDENING_FLAGS=\(\n([\s\S]*?)\n\)$/m
  .exec(SCRIPT)?.[1]
  ?.split('\n')
  .map(line => line.trim())
  .filter(Boolean)

/** Serve `handler` on loopback and run the smoke's probe against it; both handles are torn down by `t.after`. */
async function runProbeAgainst(
  t: TestContext,
  handler: RequestListener,
): Promise<{ code: number | null; out: string }> {
  const { origin } = await listenDisposable(t, handler)
  const args = [...(HARDENING ?? []), '--input-type=module', '-e', PROBE, ROOT, origin, tmpdir()]
  const { child } = spawnDisposable(t, process.execPath, args, {
    env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  child.stdout?.on('data', chunk => (out += String(chunk)))
  child.stderr?.on('data', chunk => (out += String(chunk)))
  return new Promise((done, reject) => {
    child.once('error', reject)
    child.once('close', code => done({ code, out }))
  })
}

const html =
  (body: string): RequestListener =>
  (_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(body)
  }

describe('docker-prod-smoke kovo-run --prove spine probe', { concurrency: true }, () => {
  test('the smoke defines the probe and its node hardening flags', () => {
    assert.ok(
      PROBE.includes('kernel.runProofScript('),
      'PROVE_SPINE_PROBE must drive the production prove spine',
    )
    assert.ok(!PROBE.includes("'"), 'the probe sits in a single-quoted bash string')
    assert.ok(HARDENING && HARDENING.includes('--disable-proto=delete'))
  })

  test('clean twin: benign canary is kernel-refuted with recorded 200 exchanges', async t => {
    const { code, out } = await runProbeAgainst(t, html('<h1>Smoke Home</h1>'))
    assert.equal(code, 0, out)
    assert.match(
      out,
      /^KOVO_PROVE_SPINE_OK oracle=compute_expr confirmed=false reason=causal_effect_unwitnessed exchanges=\d+ statuses=200 activations=\S+$/m,
    )
    const activations = /activations=(\S+)$/m.exec(out)?.[1]?.split(',') ?? []
    assert.deepEqual(
      activations.map(row => row.split(':')[0]),
      Object.keys(PROVE_SPINE_CAPABILITY_COUNTERS),
    )
    for (const row of activations) assert.match(row, /^[a-z_]+:[1-9]\d*$/)
  })

  test('a zero or absent activation counter fails, naming the silent capability', () => {
    const live = Object.fromEntries(
      Object.values(PROVE_SPINE_CAPABILITY_COUNTERS).map(counter => [counter, 1]),
    )
    assert.match(proveSpineActivations(live), /^http:1,/)
    for (const [capability, counter] of Object.entries(PROVE_SPINE_CAPABILITY_COUNTERS)) {
      const { [counter]: _dropped, ...absent } = live
      for (const counters of [{ ...live, [counter]: 0 }, absent])
        assert.throws(() => proveSpineActivations(counters), {
          message: `FAIL prove capabilities never activated: ${capability} (${counter})`,
        })
    }
  })

  test('vulnerable twin: an evaluated minted expression makes the probe fail closed', async t => {
    const evaluates: RequestListener = (req, res) => {
      const v = new URL(req.url ?? '/', 'http://twin').searchParams.get('v') ?? ''
      const rendered = v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
        String(Number(a) * Number(b)),
      )
      html(`<p>${rendered}</p>`)(req, res)
    }
    const { code, out } = await runProbeAgainst(t, evaluates)
    assert.notEqual(code, 0, out)
    assert.match(out, /FAIL production prove spine confirmed a finding on the clean fixture/)
    assert.doesNotMatch(out, /KOVO_PROVE_SPINE_OK/)
  })
})
