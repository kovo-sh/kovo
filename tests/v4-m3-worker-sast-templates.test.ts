import assert from 'node:assert/strict'
import { execFile as execFileCb } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

const execFile = promisify(execFileCb)
const repoRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))

function makeTempDir(t: test.TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  chmodSync(dir, 0o755)
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function dockerHasImage(image: string): Promise<boolean> {
  try {
    await execFile('docker', ['image', 'inspect', image], { timeout: 5_000 })
    return true
  } catch {
    return false
  }
}

// ============================================================================
// Suite 1: kovo-worker:v4 Hardened Offline Toolchain & worker-backend.ts
// ============================================================================

test('M3-T1: worker/Dockerfile & worker-backend.ts enforce kovo-worker:v4, TRIVY_CACHE_DIR, and 1536m/256 defaults', () => {
  const dockerfile = readFileSync(join(repoRoot, 'worker', 'Dockerfile'), 'utf8')
  const backendSrc = readFileSync(join(repoRoot, 'src', 'server', 'runtime', 'sandbox', 'worker-backend.ts'), 'utf8')
  const workerPkg = JSON.parse(readFileSync(join(repoRoot, 'worker', 'package.json'), 'utf8')) as { dependencies: Record<string, string> }
  const rootPkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8')) as { scripts: Record<string, string> }

  assert.match(dockerfile, /TRIVY_CACHE_DIR="\/opt\/trivy-cache"/)
  assert.match(dockerfile, /USER 10001:10001/)
  assert.match(backendSrc, /image = 'kovo-worker:v4'/)
  assert.match(backendSrc, /1536/)
  assert.match(backendSrc, /256/)
  assert.match(backendSrc, /4096/)
  assert.match(backendSrc, /384/)
  assert.ok(workerPkg.dependencies['@swc/core'], 'worker/package.json must include @swc/core')
  assert.ok(rootPkg.scripts['worker:build']?.includes('kovo-worker:v4'))
})

test('M3-T4: kovo-worker:v4 runs shell_exec as uid 10001 and denies network/RO-mount writes', async (t) => {
  if (!(await dockerHasImage('kovo-worker:v4'))) {
    t.skip('kovo-worker:v4 image not built')
    return
  }
  const reposDir = makeTempDir(t, 'kovo-m3-sec-')
  const appDir = join(reposDir, 'app')
  mkdirSync(appDir, { recursive: true })
  writeFileSync(join(appDir, 'index.ts'), 'export const ok = true\n')

  const backend = new LinuxWorkerBackend()
  const session = await backend.openSession(randomUUID(), AbortSignal.timeout(30_000), { reposDir })
  t.after(() => session.close())

  const probeSource = `
import fs from 'node:fs';
import net from 'node:net';
let roErr = false;
try { fs.writeFileSync('/repos/app/pwn.txt', 'x'); } catch { roErr = true; }
const sock = net.connect({ host: '1.1.1.1', port: 80, timeout: 500 });
sock.on('error', () => { process.stdout.write(JSON.stringify({ uid: process.getuid(), roErr, netBlocked: true })); });
sock.on('connect', () => { process.stdout.write(JSON.stringify({ uid: process.getuid(), roErr, netBlocked: false })); sock.destroy(); });
`
  const encoded = Buffer.from(probeSource).toString('base64')
  const scriptRes = await session.shellExec!(
    { command: `node --input-type=module -e "$(printf %s ${encoded} | base64 -d)"`, timeoutMs: 10_000 },
    AbortSignal.timeout(15_000),
  )
  assert.equal(scriptRes.truncated, false)
  const probe = JSON.parse(scriptRes.stdout) as { uid: number; roErr: boolean; netBlocked: boolean }
  assert.equal(probe.uid, 10001)
  assert.equal(probe.roErr, true)
  assert.equal(probe.netBlocked, true)
})
