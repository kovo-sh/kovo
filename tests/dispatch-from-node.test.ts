/**
 * NODES-DISPATCH (c): a worker-node `kovo-dispatch` relays to the coordinator gateway over a forced-command ssh
 * channel. Covers the shared allowlist validator, then real processes end to end: the real kovo-dispatch.mjs on the
 * "node" (KOVO_DISPATCH_HOST set) -> an `ssh` PATH shim (clean `env -i` host env) -> the gateway -> a stub (or the
 * real) host dispatcher; mode-0700 materialization, exit-code / stdout fidelity, recursion guard, SIGTERM cleanup,
 * --append retention + sweep, fail-closed rejection over the wire, and the authorized_keys forced-command line.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { TestContext } from 'node:test'
import * as relay from '../scripts/lib/dispatch-from-node.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const REAL_GATEWAY = join(REPO_ROOT, 'scripts', 'kovo-dispatch-host-gateway.mts')

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-node-dispatch-')))
  roots.push(d)
  return d
}
const exe = (path: string, body: string) => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

/** Host dispatcher stand-in: records argv, env and the materialized files it was handed, then answers. */
const STUB_DISPATCHER = `import { readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
const argv = process.argv.slice(2)
const e = process.env
const files = {}
const seen = (p) => ({ path: p, content: readFileSync(p, 'utf8'), dirMode: statSync(dirname(p)).mode & 0o777,
  fileMode: statSync(p).mode & 0o777 })
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--prompt-file') files.prompt = seen(argv[i + 1])
  if (argv[i] === '--out') writeFileSync(argv[i + 1], 'r\\u00e9sultat \\u2713\\nline 2\\n')
  if (argv[i] === '--dag' || argv[i] === '--batch') {
    files.dag = seen(argv[i + 1])
    const jobs = JSON.parse(files.dag.content)
    files.dagPrompts = jobs.map((j) => seen(resolve(dirname(argv[i + 1]), j.promptFile)))
  }
}
writeFileSync(process.env.STUB_RECORD, JSON.stringify({ argv, cwd: process.cwd(), files,
  env: { active: e.KOVO_DISPATCH_GATEWAY_ACTIVE ?? null, host: e.KOVO_DISPATCH_HOST ?? null, room: e.KOVO_ROOM_ID ?? null } }))
if (argv.includes('hang')) { process.stdout.write('READY\\n'); setInterval(() => {}, 60_000) }
else if (argv.includes('--append')) process.stdout.write('[kovo-dispatch] APPENDED run_id=run-1 jobs=s1 auto_depends_on=-\\n')
else if (argv.includes('spoof')) process.stdout.write('[kovo-dispatch-gateway] out out0 b64:ZXZpbA==\\n')
else { process.stdout.write('STUB-OUT line one\\nline two\\n'); process.stderr.write('STUB-ERR\\n'); process.exitCode = 7 }
`

interface Lab {
  dir: string
  nodeHome: string
  hostHome: string
  stateDir: string
  record: string
  reqLog: string
  sshArgsLog: string
  fakeGateway: string
  bin: string
}

/** Node home + host home + fake host repo (gateway copy, real scripts/lib, stub dispatcher) + ssh shim. */
function lab(): Lab {
  const dir = tmp()
  const fakeRoot = join(dir, 'host-repo')
  mkdirSync(join(fakeRoot, 'scripts'), { recursive: true })
  const fakeGateway = join(fakeRoot, 'scripts', 'kovo-dispatch-host-gateway.mts')
  copyFileSync(REAL_GATEWAY, fakeGateway)
  symlinkSync(join(REPO_ROOT, 'scripts', 'lib'), join(fakeRoot, 'scripts', 'lib'))
  writeFileSync(join(fakeRoot, 'scripts', 'kovo-dispatch.mjs'), STUB_DISPATCHER)
  const l: Lab = {
    dir,
    nodeHome: join(dir, 'node-home'),
    hostHome: join(dir, 'host-home'),
    stateDir: join(dir, 'host-state'),
    record: join(dir, 'stub-record.json'),
    reqLog: join(dir, 'request.json'),
    sshArgsLog: join(dir, 'ssh-args.log'),
    fakeGateway,
    bin: join(dir, 'bin'),
  }
  for (const d of [l.nodeHome, l.hostHome, l.stateDir]) mkdirSync(d, { recursive: true })
  // The shim stands in for sshd + the forced command: a clean host env, the request on stdin, the gateway only.
  exe(
    join(l.bin, 'ssh'),
    `#!/bin/sh
printf '%s\\n' "$@" > '${l.sshArgsLog}'
tee '${l.reqLog}' | env -i HOME='${l.hostHome}' PATH="$PATH" KOVO_STATE_DIR='${l.stateDir}' STUB_RECORD='${l.record}' \\
  '${process.execPath}' "$RELAY_GATEWAY"
`,
  )
  return l
}

const nodeEnv = (l: Lab, gateway: string, extra: Record<string, string> = {}) => ({
  HOME: l.nodeHome,
  PATH: `${l.bin}:${process.env.PATH}`,
  KOVO_DISPATCH_HOST: 'kovo-coordinator',
  KOVO_ROOM_ID: 'room-7',
  RELAY_GATEWAY: gateway,
  ...extra,
})
interface Ran {
  status: number | null
  stdout: string
  stderr: string
}
/** Async spawn (spawnSync would serialize the concurrent suite on the event loop). */
function run(
  t: TestContext,
  args: string[],
  o: { env: NodeJS.ProcessEnv; cwd?: string; input?: string },
): Promise<Ran> {
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: o.cwd,
    env: o.env,
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  const out: Ran = { status: null, stdout: '', stderr: '' }
  child.stdout?.on('data', (b: Buffer) => (out.stdout += b.toString()))
  child.stderr?.on('data', (b: Buffer) => (out.stderr += b.toString()))
  child.stdin?.end(o.input ?? '')
  return new Promise(ok => child.on('close', code => ok({ ...out, status: code })))
}
const runNode = (t: TestContext, l: Lab, args: string[], gateway = l.fakeGateway) =>
  run(t, [KOVO_DISPATCH, ...args], { cwd: l.dir, env: nodeEnv(l, gateway) })
const requestDirs = (l: Lab) => {
  const root = join(l.hostHome, '.cache', 'kovo', 'node-dispatch')
  return existsSync(root) ? readdirSync(root) : []
}
const request = (argv: string[], files: relay.RelayFile[] = []) => ({
  version: 1,
  origin: { node: 'kovo-worker-1', room: 'room-7' },
  argv,
  files,
})

describe('relay allowlist (shared node + host validator)', () => {
  const brief = { name: 'f0.md', content: '# brief\n' }
  it('accepts --stream / --dag / --append requests', () => {
    relay.validateRelayRequest(
      request(
        [
          '--stream',
          'feat-x',
          '--prompt-file',
          'f0.md',
          '--model',
          'opus',
          '--lease',
          'scripts/lib/*.mts',
        ],
        [brief],
      ),
    )
    const dag = {
      name: 'f1.json',
      content: JSON.stringify([{ stream: 's1', promptFile: 'f0.md', lease: ['tests/a.ts'] }]),
    }
    relay.validateRelayRequest(
      request(
        ['--dag', 'f1.json', '--auto-repair', '2', '--wave-title', "Will's wave (c)"],
        [brief, dag],
      ),
    )
    relay.validateRelayRequest(
      request(
        ['--append', 'latest', '--any-room', '--stream', 's2', '--prompt-file', 'f0.md'],
        [brief],
      ),
    )
  })
  it('rejects unknown flags, host-path flags, subcommands and DAG cmd jobs fail-closed', () => {
    const bad: [unknown, RegExp][] = [
      [
        request(['--stream', 's', '--prompt-file', 'f0.md', '--target-mirror', '/srv/x'], [brief]),
        /--target-mirror is not relayable/,
      ],
      [
        request(['--stream', 's', '--prompt-file', 'f0.md', '--out', 'x.md'], [brief]),
        /not a relay out placeholder/,
      ],
      [request(['worker-exec', '--stream', 's']), /subcommands never relay/],
      [
        request(['--dag', 'f1.json'], [{ name: 'f1.json', content: '[{"id":"c","cmd":"id"}]' }]),
        /key "cmd" is not relayable/,
      ],
      [{ ...request([]), env: { GITHUB_TOKEN: 'x' } }, /request keys must be exactly/],
    ]
    for (const [req, re] of bad) assert.throws(() => relay.validateRelayRequest(req), re)
  })
  it('rejects shell-injection values anywhere (argv and DAG strings)', () => {
    for (const v of ['$(id)', 'a;rm -rf ~', 'x`id`', 'a|b', 'line\nbreak']) {
      assert.throws(
        () => relay.validateRelayRequest(request(['--title', v])),
        /shell metacharacter/,
      )
    }
    const dag = {
      name: 'f1.json',
      content: JSON.stringify([{ stream: 's', promptFile: 'f0.md', why: 'a && b' }]),
    }
    assert.throws(
      () => relay.validateRelayRequest(request(['--dag', 'f1.json'], [brief, dag])),
      /shell metacharacter/,
    )
  })
  it('rejects .. path traversal in file refs, file names, leases and branches', () => {
    const cases: [unknown, RegExp][] = [
      [request(['--stream', 's', '--prompt-file', '../../etc/passwd'], []), /not a file carried/],
      [
        request(['--stream', 's', '--prompt-file', '..x'], [{ name: '..x', content: '' }]),
        /path traversal/,
      ],
      [request(['--lease', 'scripts/../../x']), /must be repo-relative/],
      [request(['--target-branch', 'agents/../main']), /path traversal/],
      [request(['--stream', 's'], [brief]), /not referenced/],
    ]
    for (const [req, re] of cases) assert.throws(() => relay.validateRelayRequest(req), re)
  })
  it('relays --auto-merge, --batch and identifier-valued --job-kind / --lane / --service-tier', () => {
    const dag = {
      name: 'f1.json',
      content: JSON.stringify([{ stream: 's1', promptFile: 'f0.md' }]),
    }
    relay.validateRelayRequest(request(['--batch', 'f1.json', '--auto-merge'], [brief, dag]))
    const ident = ['--job-kind', 'code-audit', '--lane', 'r305-review', '--service-tier', 'flex']
    relay.validateRelayRequest(
      request(['--stream', 's', '--prompt-file', 'f0.md', '--auto-merge', ...ident], [brief]),
    )
    for (const flag of ['--job-kind', '--lane', '--service-tier']) {
      for (const v of ['../x', 'a/b', '/abs', 'a.b', '-x'])
        assert.throws(() => relay.validateRelayRequest(request([flag, v])), /invalid value/)
      assert.throws(() => relay.validateRelayRequest(request([flag, '$(id)'])), /metacharacter/)
    }
    const cmdDag = { name: 'f1.json', content: '[{"id":"c","cmd":"id"}]' }
    assert.throws(
      () => relay.validateRelayRequest(request(['--batch', 'f1.json'], [cmdDag])),
      /--batch f1.json\[0\]: key "cmd" is not relayable/,
    )
  })
  it('--repo takes known host repo names only (never a path)', () => {
    for (const name of relay.RELAY_REPO_NAMES)
      relay.validateRelayRequest(request(['--repo', name, '--dry-run']))
    assert.deepEqual([...relay.RELAY_REPO_NAMES], ['guardian', 'foundry'])
    const bad: [string, RegExp][] = [
      ['/srv/x', /is a path/],
      ['~/foundry', /is a path/],
      ['..', /path traversal/],
      ['../guardian', /path traversal/],
      ['foundry/x', /path traversal/],
      ['other-repo', /unknown host repo/],
      ['Guardian', /unknown host repo/],
    ]
    for (const [v, re] of bad)
      assert.throws(() => relay.validateRelayRequest(request(['--repo', v])), re, v)
  })
  it('--out carries a placeholder only: once, never a path, never with --append', () => {
    const job = ['--stream', 's', '--prompt-file', 'f0.md', '--mode', 'research']
    relay.validateRelayRequest(request([...job, '--out', 'out0'], [brief]))
    for (const v of ['/etc/passwd', '../out0', 'out0/x', 'f0.md', 'result.md'])
      assert.throws(
        () => relay.validateRelayRequest(request([...job, '--out', v], [brief])),
        /not a relay out placeholder|not referenced/,
        v,
      )
    assert.throws(
      () =>
        relay.validateRelayRequest(request([...job, '--out', 'out0', '--out', 'out1'], [brief])),
      /more than once/,
    )
    assert.throws(
      () =>
        relay.validateRelayRequest(
          request(['--append', 'latest', ...job, '--out', 'out0'], [brief]),
        ),
      /cannot be relayed with --append/,
    )
    assert.throws(
      () => relay.formatGatewayOutLine('../x', Buffer.from('')),
      /invalid out placeholder/,
    )
    assert.equal(
      relay.formatGatewayOutLine('out0', Buffer.from('hi\n')),
      `${relay.GATEWAY_OUT_PREFIX}out0 b64:aGkK\n`,
    )
  })
  it('guards recursion: never relays inside the gateway, and only when a host is configured', () => {
    assert.equal(relay.shouldRelayDispatchToHost({ KOVO_DISPATCH_HOST: 'h' }), true)
    assert.equal(
      relay.shouldRelayDispatchToHost({
        KOVO_DISPATCH_HOST: 'h',
        KOVO_DISPATCH_GATEWAY_ACTIVE: '1',
      }),
      false,
    )
    assert.equal(relay.shouldRelayDispatchToHost({}), false)
    assert.throws(() => relay.relaySshArgs('-oProxyCommand=x'), /ssh alias/)
  })
})

describe(
  'node -> ssh shim -> gateway -> host dispatcher (real processes)',
  { concurrency: true },
  () => {
    it('relays a prompt file: exact stdout + exit code, 0700 materialization, no creds, cleanup', async t => {
      const l = lab()
      writeFileSync(join(l.dir, 'brief.md'), '# relayed brief\n')
      const r = await runNode(t, l, [
        '--stream',
        'feat-x',
        '--prompt-file',
        'brief.md',
        '--title=Relay test',
      ])
      assert.equal(r.status, 7, r.stderr)
      assert.equal(r.stdout, 'STUB-OUT line one\nline two\n')
      assert.ok(r.stderr.endsWith('STUB-ERR\n'), r.stderr)
      assert.match(
        r.stderr,
        /\[kovo-dispatch-gateway\] relay req=\d+-[0-9a-f-]+ node=\S+ room=room-7/,
      )
      const rec = JSON.parse(readFileSync(l.record, 'utf8'))
      assert.deepEqual(rec.env, { active: '1', host: null, room: 'room-7' })
      assert.equal(rec.files.prompt.content, '# relayed brief\n')
      assert.equal(rec.files.prompt.dirMode, 0o700)
      assert.equal(rec.files.prompt.fileMode, 0o600)
      assert.ok(
        rec.files.prompt.path.startsWith(join(l.hostHome, '.cache', 'kovo', 'node-dispatch')),
      )
      assert.deepEqual(rec.argv, [
        '--stream',
        'feat-x',
        '--prompt-file',
        rec.files.prompt.path,
        '--title',
        'Relay test',
      ])
      assert.deepEqual(requestDirs(l), [], 'request dir removed on exit')
      const req = JSON.parse(readFileSync(l.reqLog, 'utf8'))
      assert.deepEqual(
        Object.keys(req).sort(),
        ['argv', 'files', 'origin', 'version'],
        'no env / credentials on the wire',
      )
      assert.deepEqual(readFileSync(l.sshArgsLog, 'utf8').trim().split('\n').slice(-3), [
        '--',
        'kovo-coordinator',
        'kovo-dispatch-host-gateway',
      ])
      assert.ok(readFileSync(l.sshArgsLog, 'utf8').includes('BatchMode=yes'))
    })

    it('fails closed when an out line is spoofed by dispatcher output (nothing written, exit 1)', async t => {
      const l = lab()
      writeFileSync(join(l.dir, 'brief.md'), 'x\n')
      const job = [
        '--stream',
        's',
        '--prompt-file',
        'brief.md',
        '--mode',
        'research',
        '--why',
        'spoof',
      ]
      const r = await runNode(t, l, [...job, '--out', 'r.md'])
      assert.equal(r.status, 1, r.stderr)
      assert.match(r.stderr, /relay error: gateway out out0 returned more than once/)
      assert.equal(existsSync(join(l.dir, 'r.md')), false)
    })

    it('refuses on the node before any ssh when the request is not relayable', async t => {
      const l = lab()
      writeFileSync(join(l.dir, 'brief.md'), 'x\n')
      const r = await runNode(t, l, [
        '--stream',
        'feat-x',
        '--prompt-file',
        'brief.md',
        '--repo',
        '/srv/other',
      ])
      assert.equal(r.status, relay.RELAY_REJECT_EXIT_CODE)
      assert.match(r.stderr, /relay error: --repo: "\/srv\/other" is a path/)
      assert.equal(existsSync(l.sshArgsLog), false, 'ssh never ran')
    })

    it('the gateway rejects a crafted traversal request fail-closed (dispatcher never runs)', async t => {
      const l = lab()
      const crafted = JSON.stringify(
        request(['--stream', 's', '--prompt-file', '../../../etc/passwd']),
      )
      const r = await run(t, [l.fakeGateway], {
        input: crafted,
        env: { HOME: l.hostHome, PATH: process.env.PATH, STUB_RECORD: l.record },
      })
      assert.equal(r.status, 2)
      assert.match(r.stderr, /not a file carried in the relay request/)
      assert.equal(existsSync(l.record), false)
    })

    it('forwards SIGTERM to the host dispatcher, exits 143 and removes the request dir', async t => {
      const l = lab()
      const req = request(
        ['--stream', 's', '--prompt-file', 'f0.md', '--why', 'hang'],
        [{ name: 'f0.md', content: 'x' }],
      )
      const { child } = spawnDisposable(t, process.execPath, [l.fakeGateway], {
        env: { HOME: l.hostHome, PATH: process.env.PATH, STUB_RECORD: l.record },
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      child.stdin?.end(JSON.stringify(req))
      await new Promise<void>(ok =>
        child.stdout?.on('data', (b: Buffer) => b.toString().includes('READY') && ok()),
      )
      assert.equal(requestDirs(l).length, 1)
      child.kill('SIGTERM')
      const code = await new Promise<number | null>(ok => child.on('close', c => ok(c)))
      assert.equal(code, 143)
      assert.deepEqual(requestDirs(l), [])
    })

    it('prints the restrict + forced-command authorized_keys line', async t => {
      const l = lab()
      const pub = join(l.dir, 'node.pub')
      writeFileSync(pub, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake kovo-worker-1\n')
      const r = await run(t, [REAL_GATEWAY, '--authorized-keys-line', pub], { env: process.env })
      assert.equal(r.status, 0, r.stderr)
      assert.equal(
        r.stdout,
        `restrict,command="cd '${REPO_ROOT}' && exec '${process.execPath}' scripts/kovo-dispatch-host-gateway.mts" ` +
          'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake kovo-worker-1\n',
      )
      writeFileSync(pub, 'command="sh" ssh-ed25519 AAAA x\n')
      assert.equal(
        (await run(t, [REAL_GATEWAY, '--authorized-keys-line', pub], { env: process.env })).status,
        2,
      )
    })
  },
)
