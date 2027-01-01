/**
 * `--attach` through the node relay: the node carries the file's bytes, the gateway writes them into its private request
 * dir and points the dispatcher there. A path the node merely names, traversal, credential files and oversized files are
 * refused on whichever side sees them first.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { ATTACH_MAX_BYTES } from '../scripts/lib/dispatch-attachments.mts'
import {
  buildRelayRequest,
  rebaseRelayFileArgs,
  RELAY_ENVELOPE_MAX_BYTES,
  RelayRejectError,
  validateRelayRequest,
  type RelayRequest,
} from '../scripts/lib/dispatch-from-node.mts'
import { materializeAttachment } from '../scripts/lib/dispatch-relay-attachments.mts'
import { parseDispatchArgs } from '../scripts/lib/kovo-dispatch-args.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const { babysitDispatchArgv } = (await import('../scripts/run-babysitter.mjs' as string)) as {
  babysitDispatchArgv: (o: {
    tag: string
    model: string
    reportPath: string
    briefPath: string
    attach: readonly string[]
  }) => string[]
}

const SCRIPTS = join(import.meta.dirname, '..', 'scripts')
const GATEWAY = join(SCRIPTS, 'kovo-dispatch-host-gateway.mts')
const root = mkdtempSync(join(tmpdir(), 'attach-relay-'))
after(() => rmSync(root, { recursive: true, force: true }))

const put = (rel: string, content: string | Buffer) => {
  const path = join(root, rel)
  mkdirSync(join(path, '..'), { recursive: true })
  writeFileSync(path, content)
  return path
}
const brief = put('brief.md', '# Task\n\nDiagnose the attached run log.\n')
const LOG = Buffer.from([0x6c, 0x6f, 0x67, 0x0a, 0xff, 0x00, 0xfe]) // not valid UTF-8: must survive unchanged
const snapshot = put('run/run-snapshot.log', LOG)
const JOB = ['--stream', 's1', '--mode', 'research', '--prompt-file', brief]

const babysitArgs = (attach: readonly string[]) =>
  babysitDispatchArgv({
    tag: 'pool-auto',
    model: 'sol',
    reportPath: join(root, 'report.json'),
    briefPath: brief,
    attach,
  }).slice(2)
const build = (argv: readonly string[]) =>
  buildRelayRequest(argv, { cwd: root, env: { KOVO_ROOM_ID: 'room-a' }, node: 'node-a' }).request
const rejects = (fn: () => unknown, message: RegExp) =>
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof RelayRejectError, String(err))
    assert.match(err.message, message)
    return true
  })
const attachRequest = (ref: string, files: RelayRequest['files']): RelayRequest => ({
  version: 1,
  origin: { node: 'node-a', room: 'room-a' },
  argv: ['--stream', 's1', '--mode', 'research', '--prompt-file', 'f0.md', '--attach', ref],
  files: [{ name: 'f0.md', content: '# Task\n' }, ...files],
})
const b64 = (s: string | Buffer) => Buffer.from(s).toString('base64')
/** What the gateway does with a validated request's files. */
const materialize = (req: RelayRequest) => {
  const dir = mkdtempSync(join(root, 'req-'))
  for (const f of req.files)
    if (f.name.includes('/')) materializeAttachment(f, dir, RelayRejectError)
    else writeFileSync(join(dir, f.name), f.content)
  return dir
}

describe('relayed --attach', () => {
  it('carries the babysitter snapshot and rewrites argv to the materialized copy', () => {
    const req = build(babysitArgs([snapshot]))
    assert.ok(!JSON.stringify(req).includes(root), 'no node path crosses the wire')
    const dir = materialize(validateRelayRequest(JSON.parse(JSON.stringify(req))))
    const { argv } = rebaseRelayFileArgs(req, dir, name => name)
    const placed = argv[argv.indexOf('--attach') + 1]
    assert.equal(placed, join(dir, 'a0', 'run-snapshot.log'))
    assert.deepEqual(readFileSync(placed), LOG)
    assert.equal(statSync(placed).mode & 0o777, 0o600)
    assert.deepEqual(parseDispatchArgs(argv, { cwd: root }).jobs[0].attach, [placed])
  })

  it('repeats, accepts the inline form, and keeps gateway-owned names apart', () => {
    const retain = put('run/retain.json', '{}')
    const req = build([...JOB, '--attach', snapshot, `--attach=${retain}`])
    assert.deepEqual(
      req.argv.filter((_, i) => req.argv[i - 1] === '--attach'),
      ['a0/run-snapshot.log', 'a1/retain.json'],
    )
    assert.ok(!readdirSync(materialize(req)).includes('retain.json'))
  })

  it('carries DAG attachments relative to the manifest; equal basenames of two jobs stay apart', () => {
    put('dag/x/in.csv', 'x')
    put('dag/y/in.csv', 'y')
    const job = { promptFile: '../brief.md', mode: 'research' }
    const dag = put(
      'dag/dag.json',
      JSON.stringify([
        { ...job, id: 'j1', stream: 'j1', attach: 'x/in.csv' },
        { ...job, id: 'j2', stream: 'j2', attach: ['y/in.csv'] },
        { ...job, id: 'j3', stream: 'j3', attach: ['x/in.csv'] },
      ]),
    )
    const req = build(['--dag', dag])
    assert.equal(req.files.filter(f => f.name.startsWith('a')).length, 2, 'a shared file once')
    const dir = materialize(req)
    const { argv } = rebaseRelayFileArgs(req, dir, name => name)
    const jobs = parseDispatchArgs(argv, { cwd: root }).jobs as { attach?: string[] }[]
    assert.deepEqual(
      jobs.map(j => j.attach?.map(p => readFileSync(p, 'utf8'))),
      [['x'], ['y'], ['x']],
    )
  })
})

describe('relayed --attach fails closed', () => {
  it('a path that is not a carried attachment', () => {
    for (const ref of ['/etc/hostname', '../foo', 'a0/../foo', 'a0/x.log', 'f0.md'])
      rejects(
        () => validateRelayRequest(attachRequest(ref, [])),
        /--attach: .* is not an attachment carried/,
      )
    const dagReq = (attach: unknown) => ({
      ...attachRequest('', []),
      argv: ['--dag', 'f1.json'],
      files: [
        { name: 'f0.md', content: '# Task\n' },
        {
          name: 'f1.json',
          content: JSON.stringify([{ stream: 's', promptFile: 'f0.md', attach }]),
        },
      ],
    })
    for (const attach of [['/etc/hostname'], ['f0.md'], [7]])
      rejects(() => validateRelayRequest(dagReq(attach)), /attach: .* is not an attachment carried/)
    rejects(() => validateRelayRequest(dagReq('/etc/hostname')), /attach must be a list/)
  })

  it('a carried name that leaves its slot', () => {
    for (const name of [
      '../foo',
      'a0/../foo',
      'a0/..',
      '/a0/foo',
      'a0/b/foo',
      'a0/.ssh',
      'b0/foo',
    ]) {
      const files = [{ name, content: b64('x') }]
      rejects(() => validateRelayRequest(attachRequest(name, files)), /invalid relayed file name/)
      rejects(() => materializeAttachment(files[0], root, RelayRejectError), /invalid relayed/)
    }
  })

  it('an attachment used as a prompt, an unreferenced one, and malformed base64', () => {
    const file = { name: 'a0/x.md', content: b64('x') }
    const asPrompt = attachRequest('a0/x.md', [file])
    asPrompt.argv[asPrompt.argv.indexOf('f0.md')] = 'a0/x.md'
    rejects(() => validateRelayRequest(asPrompt), /--prompt-file: .* is not a file carried/)
    const stray = attachRequest('a0/x.md', [file, { name: 'a1/y.md', content: '' }])
    rejects(() => validateRelayRequest(stray), /not referenced by argv or DAG: a1\/y\.md/)
    const bad = attachRequest('a0/x.md', [{ name: 'a0/x.md', content: 'not base64!' }])
    rejects(() => validateRelayRequest(bad), /malformed base64/)
  })

  it('credential files on the node, directly or through a symlink, from argv or a DAG', () => {
    const secret = put('credentials/key.txt', 'dummy')
    const link = join(root, 'innocent.txt')
    symlinkSync(secret, link)
    for (const path of [secret, link])
      rejects(() => build([...JOB, '--attach', path]), /credential files are never shipped/)
    const home = process.env.HOME
    process.env.HOME = root
    try {
      const key = put('.ssh/id_test', 'dummy')
      rejects(() => build([...JOB, '--attach', key]), /credential files are never shipped/)
    } finally {
      if (home === undefined) delete process.env.HOME
      else process.env.HOME = home
    }
    const entry = { stream: 's', promptFile: 'brief.md', attach: ['credentials/key.txt'] }
    const dag = put('dag-secret.json', JSON.stringify([entry]))
    rejects(() => build(['--dag', dag]), /credential files are never shipped/)
  })

  it('files over the per-file limit on both sides, and requests over the envelope limit', () => {
    const big = Buffer.alloc(ATTACH_MAX_BYTES + 1)
    rejects(() => build([...JOB, '--attach', put('big.log', big)]), /big\.log is \d+ bytes \(max/)
    const sent = attachRequest('a0/big.log', [{ name: 'a0/big.log', content: b64(big) }])
    rejects(() => validateRelayRequest(sent), /a0\/big\.log is \d+ bytes \(max/)
    const count = Math.ceil(RELAY_ENVELOPE_MAX_BYTES / ATTACH_MAX_BYTES)
    const full = Array.from({ length: count }, (_, i) =>
      put(`full-${i}.log`, big.subarray(0, ATTACH_MAX_BYTES)),
    )
    rejects(
      () => build([...JOB, ...full.flatMap(p => ['--attach', p])]),
      /RELAY_ENVELOPE_MAX_BYTES/,
    )
  })
})

describe('the real dispatcher and gateway processes', () => {
  const host = hermeticHostEnv(join(root, 'host'), {
    KOVO_COMPUTE_POOL: JSON.stringify({
      nodes: [
        { name: 'local', disabled: true },
        { name: 'w1', host: 'w1', codexAttested: true },
      ],
    }),
  })
  const requests = join(host.HOME, '.cache', 'kovo', 'node-dispatch')

  it('a node dispatch reaches the host dispatcher with the gateway copy', () => {
    const envFile = put('host-env.json', JSON.stringify(host))
    // The ssh shim is the wire: it starts the gateway with the host's environment only.
    const shim = put(
      'bin/ssh',
      `#!${process.execPath}
const { spawnSync } = require('node:child_process')
const env = JSON.parse(require('node:fs').readFileSync(${JSON.stringify(envFile)}, 'utf8'))
process.exit(spawnSync(process.execPath, [${JSON.stringify(GATEWAY)}], { env, stdio: 'inherit' }).status ?? 1)
`,
    )
    spawnSync('chmod', ['755', shim])
    const node = hermeticHostEnv(join(root, 'node'), {
      KOVO_DISPATCH_HOST: 'coordinator',
      KOVO_ROOM_ID: 'room-a',
      PATH: `${join(root, 'bin')}:${process.env.PATH}`,
    })
    const r = spawnSync(
      process.execPath,
      [join(SCRIPTS, 'kovo-dispatch.mjs'), ...babysitArgs([snapshot]), '--dry-run'],
      { cwd: root, env: node, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /\[kovo-dispatch-gateway\] relay req=/)
    assert.match(r.stdout, /attachments\/run-snapshot\.log/)
    assert.ok(!r.stdout.includes(snapshot), 'the host never sees the node path')
    assert.deepEqual(readdirSync(requests), [], 'the request dir is removed')
  })

  it('the gateway refuses a hostile request with exit 2 and leaves nothing behind', () => {
    const gateway = (req: RelayRequest) =>
      spawnSync(process.execPath, [GATEWAY], {
        input: JSON.stringify(req),
        env: host,
        encoding: 'utf8',
      })
    const raw = gateway(attachRequest('/etc/hostname', []))
    assert.equal(raw.status, 2, raw.stderr)
    assert.match(raw.stderr, /not an attachment carried/)
    // A legal basename that the attachment path policy still refuses once the file is on disk.
    const name = 'a0/credentials'
    const secret = gateway(attachRequest(name, [{ name, content: b64('x') }]))
    assert.equal(secret.status, 2, secret.stderr)
    assert.match(secret.stderr, /credential files are never shipped/)
    assert.deepEqual(readdirSync(requests), [])
  })
})
