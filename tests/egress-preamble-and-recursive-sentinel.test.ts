import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { registerWatchedRunSecret } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { RUN_FS_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-run-fs.ts'
import { snapshotFsSentinelTree } from '../src/server/runtime/lab/fs-sentinel-snapshot.ts'
import {
  LAB_EGRESS_PREAMBLE_HOST,
  LAB_EGRESS_SINK_PORT,
  bindLabProxyEgressSink,
} from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import '../src/server/storage/oob-relay.ts'

const RUN_ID = 'run-c66-egress-own'
const OTHER_RUN = 'run-c66-egress-other'
const NETWORK = 'kovo-lab-c66egress-0011aabb'
const PROXY = 'kovo-lab-proxy-c66egress'
const OWN_IP = '172.31.0.5'
const ORIGIN = 'https://target.example'
const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c66-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Docker fake: one own-run container on the lab network. */
async function fakeDocker(args: string[]): Promise<string> {
  if (args[0] === 'network')
    return JSON.stringify({ cidown: { Name: 'kovo-lab-own', IPv4Address: `${OWN_IP}/16` } })
  if (args[0] === 'inspect' && args.at(-1) === PROXY) return JSON.stringify({ [NETWORK]: {} })
  if (args[0] === 'inspect') return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID })
  throw new Error(`unexpected docker argv ${args.join(' ')}`)
}

function exchange(path: string, payload: string): Promise<string> {
  return new Promise(resolve => {
    let reply = ''
    const socket: Socket = connect({ path }, () => socket.write(payload))
    socket.on('data', chunk => (reply += chunk.toString('utf8')))
    socket.on('error', () => socket.destroy())
    socket.on('close', () => resolve(reply))
  })
}

/** A real broker serving callbacks on its relay socket, plus the run's egress sink spliced onto it. */
async function egressRig(t: TestContext) {
  const dir = scratch(t)
  const relaySocketPath = join(dir, 'relay.sock')
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0, relaySocketPath })
  const events: { kind: string; detail: Record<string, unknown> }[] = []
  const binding = await bindLabProxyEgressSink({
    runId: RUN_ID,
    proxyContainer: PROXY,
    proxyDir: dir,
    env: { KOVO_CANARY_RELAY_SOCKET: relaySocketPath },
    docker: fakeDocker,
    emit: (kind, _message, detail) => events.push({ kind, detail }),
  })
  if (binding.kind !== 'bound') throw new Error('egress sink not bound')
  t.after(() => binding.sink.close())
  const callback = broker.mintCanary(RUN_ID, 'exfil-callback', ORIGIN)
  const url = new URL(callback.httpUrl)
  const request = (extra = '') =>
    `GET ${url.pathname}${url.search} HTTP/1.1\r\nHost: cb.test\r\n${extra}Connection: close\r\n\r\n`
  const viaSink = (extra = '') =>
    exchange(
      binding.sink.socketPath,
      `CONNECT ${OWN_IP}:${LAB_EGRESS_SINK_PORT} HTTP/1.1\r\nHost: ${LAB_EGRESS_PREAMBLE_HOST}\r\n\r\n` +
        request(extra),
    )
  const hits = () => broker.checkCanary(callback.token, { runId: RUN_ID }).hits
  return { broker, events, relaySocketPath, request, viaSink, hits }
}

describe('host-HMAC egress preamble', () => {
  it('binds { runId, containerId, connId } into the relayed callback and strips it from stored headers', async t => {
    const rig = await egressRig(t)
    assert.match(await rig.viaSink(), /^HTTP\/1\.1 200 /)
    const [hit] = rig.hits()
    const attributed = rig.events.find(e => e.kind === 'lab.egress_sink.attributed')
    assert.equal(typeof attributed?.detail.connId, 'string')
    assert.deepEqual(hit?.peerAttestation, {
      kind: 'attested',
      runId: RUN_ID,
      containerId: 'cidown',
      connId: attributed?.detail.connId,
    })
    assert.equal(
      Object.keys(hit?.headers ?? {}).some(name => name.includes('preamble')),
      false,
    )
  })

  it('records missing, forged, and peer-duplicated preambles as unattested', async t => {
    const rig = await egressRig(t)
    await exchange(rig.relaySocketPath, rig.request())
    const forgedHeader = `x-kovo-egress-preamble: ${Buffer.from(
      JSON.stringify({ runId: RUN_ID, containerId: 'cidown', connId: 'c1' }),
    ).toString('base64url')}.${'A'.repeat(43)}\r\n`
    await exchange(rig.relaySocketPath, rig.request(forgedHeader))
    // A peer smuggling its own preamble through the sink collides with the host's and voids both.
    await rig.viaSink(forgedHeader)
    assert.deepEqual(
      rig.hits().map(h => h.peerAttestation),
      [
        { kind: 'unattested', reason: 'missing' },
        { kind: 'unattested', reason: 'forged' },
        { kind: 'unattested', reason: 'forged' },
      ],
    )
  })
})

describe('WatchedRunSecret pre-redaction digest capture', () => {
  it('attests same-run watched secrets by kind + sha256 + plane and never stores a raw value', async t => {
    const rig = await egressRig(t)
    const own = 'f'.repeat(8) + '0123456789abcdef'.repeat(3) + 'e'.repeat(8)
    const foreign = '9'.repeat(8) + 'fedcba9876543210'.repeat(3) + '1'.repeat(8)
    const disposeOwn = registerWatchedRunSecret(RUN_ID, { secretKind: 'fs_sentinel', value: own })
    const disposeForeign = registerWatchedRunSecret(OTHER_RUN, {
      secretKind: 'oidc_code',
      value: foreign,
    })
    t.after(disposeForeign)
    await exchange(rig.relaySocketPath, rig.request(`x-leak: ${own}\r\nx-other: ${foreign}\r\n`))
    disposeOwn()
    await exchange(rig.relaySocketPath, rig.request(`x-leak: ${own}\r\n`))
    const [first, afterDispose] = rig.hits()
    assert.deepEqual(first?.watchedSecretEchoes, [
      { secretKind: 'fs_sentinel', secretSha256: sha256(own), plane: 'header' },
    ])
    const stored = JSON.stringify(first)
    assert.equal(stored.includes(own), false, 'own watched secret redacted')
    assert.equal(
      stored.includes(foreign),
      false,
      'cross-run watched secret redacted, never attested',
    )
    assert.equal(afterDispose?.watchedSecretEchoes, undefined)
  })
})

describe('recursive O_NOFOLLOW sentinel tree snapshot', () => {
  const BOUND = 64
  const NONCE = 'c'.repeat(BOUND)

  it('descends nested directories and refuses links without following them', t => {
    const root = scratch(t)
    const drop = join(root, 'drop')
    mkdirSync(join(drop, 'a', 'b'), { recursive: true })
    const nonce = NONCE
    writeFileSync(join(drop, 'a', 'b', 'slip'), nonce)
    writeFileSync(join(root, 'outside'), nonce)
    mkdirSync(join(root, 'outside-dir'))
    writeFileSync(join(root, 'outside-dir', 'hidden'), nonce)
    symlinkSync(join(root, 'outside'), join(drop, 'a', 'file-link'))
    symlinkSync(join(root, 'outside-dir'), join(drop, 'dir-link'))
    writeFileSync(join(drop, 'big'), 'd'.repeat(BOUND + 1))
    writeFileSync(join(drop, 'templated'), `<?x\n${nonce}\n`)
    writeFileSync(join(drop, `${nonce}.name`), 'd'.repeat(BOUND + 1))
    writeFileSync(join(drop, 'bin'), Buffer.from([0xff, 0xfe, 0x00]))
    const before = Date.now()
    const snap = snapshotFsSentinelTree(drop, { maxCanonicalExpectedBytes: BOUND, nonce: NONCE })
    assert.ok(snap.kind === 'complete')
    assert.ok(snap.atMs >= before && snap.atMs <= Date.now(), 'host ms instant the walk began')
    const withheld = (reason: string) => ({ kind: 'withheld', reason })
    assert.deepEqual(
      { ...snap, atMs: 0 },
      {
        kind: 'complete',
        atMs: 0,
        oversizedEntries: 3,
        refusedNonRegularEntries: 2,
        entries: [
          {
            name: 'a',
            contentSha256: '',
            content: { kind: 'directory' },
            nonceCarriage: { kind: 'unscanned' },
          },
          {
            name: 'a/b',
            contentSha256: '',
            content: { kind: 'directory' },
            nonceCarriage: { kind: 'unscanned' },
          },
          {
            name: 'a/b/slip',
            contentSha256: sha256(nonce),
            content: { kind: 'whole', text: nonce },
            nonceCarriage: { kind: 'exact' },
          },
          {
            name: 'a/file-link',
            contentSha256: '',
            content: withheld('non_regular'),
            nonceCarriage: { kind: 'unscanned' },
          },
          {
            name: 'big',
            contentSha256: '',
            content: withheld('oversized'),
            nonceCarriage: { kind: 'absent' },
          },
          {
            name: 'bin',
            contentSha256: createHash('sha256')
              .update(Buffer.from([0xff, 0xfe, 0x00]))
              .digest('hex'),
            content: withheld('non_utf8'),
            nonceCarriage: { kind: 'absent' },
          },
          {
            name: `${nonce}.name`,
            contentSha256: '',
            content: withheld('oversized'),
            nonceCarriage: { kind: 'absent' },
          },
          {
            name: 'dir-link',
            contentSha256: '',
            content: withheld('non_regular'),
            nonceCarriage: { kind: 'unscanned' },
          },
          {
            name: 'templated',
            contentSha256: '',
            content: withheld('oversized'),
            nonceCarriage: { kind: 'contains' },
          },
        ],
      },
    )
    const linkedRoot = join(root, 'linked-drop')
    symlinkSync(drop, linkedRoot)
    assert.throws(
      () => snapshotFsSentinelTree(linkedRoot, { maxCanonicalExpectedBytes: BOUND, nonce: NONCE }),
      {
        code: 'ENOTDIR',
      },
    )
  })

  it('refuses a writer-less nested FIFO without blocking the host walk', t => {
    const drop = scratch(t)
    mkdirSync(join(drop, 'nested'))
    const made = spawnSync('mkfifo', [join(drop, 'nested', 'fifo')], { timeout: 1_000 })
    assert.equal(made.status, 0)
    const module = new URL('../src/server/runtime/lab/fs-sentinel-snapshot.ts', import.meta.url)
    const child = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '--eval',
        `import { snapshotFsSentinelTree } from ${JSON.stringify(module.href)}
         const snap = snapshotFsSentinelTree(process.argv[1], { maxCanonicalExpectedBytes: ${BOUND}, nonce: '${NONCE}' })
         console.log(JSON.stringify(snap))`,
        drop,
      ],
      { encoding: 'utf8', timeout: 3_000, killSignal: 'SIGKILL' },
    )
    assert.equal(child.status, 0, child.stderr)
    const snap = JSON.parse(child.stdout) as { atMs: number }
    assert.ok(Number.isSafeInteger(snap.atMs))
    assert.deepEqual(
      { ...snap, atMs: 0 },
      {
        kind: 'complete',
        atMs: 0,
        oversizedEntries: 0,
        refusedNonRegularEntries: 1,
        entries: [
          {
            name: 'nested',
            contentSha256: '',
            content: { kind: 'directory' },
            nonceCarriage: { kind: 'unscanned' },
          },
          {
            name: 'nested/fifo',
            contentSha256: '',
            content: { kind: 'withheld', reason: 'non_regular' },
            nonceCarriage: { kind: 'unscanned' },
          },
        ],
      },
    )
  })

  it('is inconclusive past the descriptor depth bound and the registered entry ceiling', t => {
    const deep = scratch(t)
    let path = deep
    for (let i = 0; i < 40; i++) path = join(path, 'd')
    mkdirSync(path, { recursive: true })
    const depthSnap = snapshotFsSentinelTree(deep, {
      maxCanonicalExpectedBytes: BOUND,
      nonce: NONCE,
    })
    assert.equal(depthSnap.kind, 'inconclusive')
    assert.equal(depthSnap.reason, 'depth_ceiling_exceeded')

    const wide = scratch(t)
    mkdirSync(join(wide, 'sub'))
    for (let i = 0; i < RUN_FS_BUDGETS.maxListPageEntries; i++)
      writeFileSync(join(wide, 'sub', String(i)), '')
    assert.deepEqual(
      snapshotFsSentinelTree(wide, { maxCanonicalExpectedBytes: BOUND, nonce: NONCE }),
      {
        kind: 'inconclusive',
        reason: 'entry_ceiling_exceeded',
        maxEntries: RUN_FS_BUDGETS.maxListPageEntries,
      },
    )
  })
})
