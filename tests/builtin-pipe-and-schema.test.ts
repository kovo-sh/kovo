import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { RuntimeSandboxPort } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
  type CodingSwarmToolHandlers,
} from '../src/server/engine/coding-swarm/tool-surface.ts'

test('accepts a jq pipe on either heredoc boundary', () => {
  const script = "console.log('status')\n"
  for (const command of [
    `kovo-run <<'EOF'\n${script}EOF | jq '.status'`,
    `kovo-run <<'EOF' | jq '.status'\n${script}EOF`,
  ]) {
    const parsed = parseCodingSwarmCommand(command, undefined)
    assert.equal(parsed.kind, 'builtin')
    assert.equal(parsed.stdin, script)
    assert.equal(parsed.pipeTail, "jq '.status'")
  }
})

test('accepts a single rg filter and preserves the builtin arguments', () => {
  const parsed = parseCodingSwarmCommand('kovo-board list | rg foo', undefined)
  assert.equal(parsed.kind, 'builtin')
  assert.deepEqual(parsed.argv, ['list'])
  assert.equal(parsed.pipeTail, 'rg foo')
})

const pipeArgvOf = (tail: string) => {
  const parsed = parseCodingSwarmCommand(`kovo-board list | ${tail}`, undefined)
  return parsed.kind === 'builtin' && 'pipeArgv' in parsed ? parsed.pipeArgv : parsed.kind
}

test('jq argv carries no `--` separator (Debian jq 1.6 rejects it) while rg keeps one', () => {
  assert.deepEqual(pipeArgvOf('jq -r .status'), ['jq', '-r', '.status'])
  assert.deepEqual(pipeArgvOf("jq -r -- '.status'"), ['jq', '-r', '.status'])
  assert.deepEqual(pipeArgvOf('rg -i foo'), ['rg', '--no-config', '-i', '--', 'foo'])
  assert.deepEqual(pipeArgvOf('rg -F -- -dash'), ['rg', '--no-config', '-F', '--', '-dash'])
})

test('a dash-leading jq filter is refused with or without a model-supplied `--`', () => {
  for (const tail of ['jq -r -x', 'jq -- -x', 'jq -r -- --arg'])
    assert.equal(pipeArgvOf(tail), 'error')
  assert.equal(pipeArgvOf('rg -dash'), 'error')
})

for (const command of [
  'kovo-run ...; rm -rf /',
  'kovo-run ... && id',
  'kovo-run ... || id',
  'kovo-run ... > /tmp/x',
  'kovo-run>/tmp/x',
  'kovo-run 2>/tmp/x',
  'kovo-run 2>&1 >/tmp/x',
  'kovo-run $(id)',
  'kovo-run$(id)',
  'kovo-run "$(id)"',
  'kovo-run "`id`"',
  'kovo-run --hypothesis <(id)',
  'kovo-run |& rg foo',
  'kovo-run | rg foo > /tmp/x',
  'kovo-run | rg "$(id)"',
  'kovo-run | rg foo; id',
  'kovo-run | rg foo | jq .',
  'kovo-run | rg --pre=helper foo',
  'kovo-run | rg -iz foo',
  'kovo-run | jq -f filter.jq',
  'kovo-run | jq . input.json',
  'kovo-run | tee output.txt',
  "kovo-run <<'EOF'\nconsole.log(1)\nEOF | jq .\nid",
]) {
  test(`rejects ${JSON.stringify(command)} with exit 2`, () => {
    const parsed = parseCodingSwarmCommand(command, undefined)
    assert.equal(parsed.kind, 'error')
    assert.equal(parsed.exit, 2)
  })
}

const bashCall = (command: string, h: CodingSwarmToolHandlers) =>
  dispatchCodingSwarmToolCall(
    {
      id: 'test',
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    },
    h,
  )

/** A real `bash` standing in for the sandbox, with an `rg` shim that checks its exact argv and echoes stdin. */
const bashSandbox = (seen: string[]): RuntimeSandboxPort => ({
  async execBash({ command }) {
    seen.push(command)
    const shim = 'rg() { [[ "$*" == "--no-config -F -- literal; | >" ]] || return 42; cat; }'
    const child = spawnSync('bash', ['-c', `${shim}\n${command}`], {
      encoding: 'utf8',
      timeout: 1_000,
    })
    assert.ifError(child.error)
    assert.equal(child.stderr, '')
    return { exitCode: child.status!, stdout: child.stdout, stderr: '' }
  },
})

for (const mounted of [false, true]) {
  test(`dispatches the builtin first and pipes its exact output to the sandbox filter (mounted=${mounted})`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'builtin-pipe-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const seen: string[] = []
    const sandbox = bashSandbox(seen)
    // A mounted workspace whose mount point is the host dir itself, so the host bash reads the same file.
    const workspace = {
      scratchDir: dir,
      mountedAt: dir,
      shared: { hostDir: join(dir, 'shared'), mountedAt: join(dir, 'shared') },
      sandbox,
      release: async () => {},
    }
    const scratch = new WorkerScratch(dir, mounted ? workspace : undefined)
    const input = "single ' quote, $(printf expanded), \\c, and NUL:\0\nlast line"
    const output = await bashCall("kovo-run <<'EOF'\nscript\nEOF | rg -F 'literal; | >'", {
      async kovoRun(argv, stdin) {
        assert.deepEqual(argv, [])
        assert.equal(stdin, 'script\n')
        return { exitCode: 0, text: input }
      },
      kovoBoard: () => assert.fail('unexpected board call'),
      shell: async () => assert.fail('a builtin pipe never reaches the shell handler'),
      pipeBuiltin: async (out, filterArgv) =>
        (await scratch.pipeBuiltin(out, filterArgv, sandbox, mounted))!,
      counter: () => {},
    })
    assert.deepEqual(output, { exitCode: 0, text: input })
    assert.equal(readFileSync(join(dir, 'last-run.out'), 'utf8'), input)
    assert.equal(seen.length, 1)
    if (mounted)
      assert.ok(seen[0]!.startsWith('cat ') && seen[0]!.includes(`${join(dir, 'last-run.out')}`))
    else assert.ok(seen[0]!.startsWith('printf %b '))
  })
}

test('pipefail: a failing builtin still feeds the filter and keeps its own exit', async () => {
  const failure = { exitCode: 2, text: 'builtin usage error' }
  const filtered: string[] = []
  assert.deepEqual(
    await bashCall('kovo-board list | rg usage', {
      kovoRun: async () => assert.fail('unexpected run call'),
      kovoBoard: () => failure,
      shell: async () => assert.fail('a builtin pipe never reaches the shell handler'),
      pipeBuiltin: async out => {
        filtered.push(out)
        return { exitCode: 0, text: out }
      },
      counter: () => {},
    }),
    {
      exitCode: 2,
      text: 'builtin usage error\n[pipefail] kovo-board exited 2; its full output is in last-run.out',
    },
  )
  assert.deepEqual(filtered, ['builtin usage error'])
})

test('the bash schema advertises the container analysis tools and live HTTP route', () => {
  const bash = CODING_SWARM_TOOLS.find(tool => tool.function.name === 'bash')
  assert.ok(bash)
  const toolsLine = bash.function.description
    .split('\n')
    .find(line => line.startsWith('Available container tools'))
  assert.ok(toolsLine)
  for (const tool of ['rg', 'jq', 'python3', 'ast-grep (sg)', 'opengrep']) {
    assert.ok(toolsLine.includes(tool), `missing ${tool}`)
  }
  assert.doesNotMatch(bash.function.description, /\/opt\/kovo-worker\/analyzers\/\S*\.ts/)
  assert.match(toolsLine, /curl and wget are absent in the --network none container/)
  assert.match(toolsLine, /Use kovo-run for all live HTTP/)
})

test('every advertised container tool is executed by the worker image final-stage smoke check', () => {
  const dockerfile = readFileSync(new URL('../worker/Dockerfile', import.meta.url), 'utf8')
  const finalStage = dockerfile.slice(dockerfile.lastIndexOf('\nFROM '))
  const smoke = finalStage.split(/\n(?=RUN )/).find(run => run.includes('opengrep --version'))
  assert.ok(smoke, 'final-stage smoke RUN not found')
  const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
  const listed = /Available container tools: ([^.]+)\./.exec(bash)?.[1]
  assert.ok(listed, 'advertised container tool list not found')
  // `ast-grep (sg)` advertises the `sg` executable; every entry must be a bare executable name.
  const advertised = listed.split(', ').map(t => /\((\w+)\)$/.exec(t)?.[1] ?? t)
  assert.ok(
    advertised.every(t => /^[\w-]+$/.test(t)),
    advertised.join(','),
  )
  assert.ok(advertised.length >= 5, advertised.join(','))
  for (const tool of advertised)
    assert.match(
      smoke,
      new RegExp(`(^|[\\s&])${tool} --version >/dev/null`),
      `${tool} is not version-checked`,
    )
  // The exact argv shapes readOnlyPipeArgv emits must run against the image's jq and rg.
  assert.deepEqual(pipeArgvOf('jq -r .a'), ['jq', '-r', '.a'])
  assert.ok(smoke.includes('| jq -r .a)'), 'jq pipe argv shape not exercised')
  assert.deepEqual(pipeArgvOf('rg -F x'), ['rg', '--no-config', '-F', '--', 'x'])
  assert.ok(smoke.includes('| rg --no-config -F -- x)'), 'rg pipe argv shape not exercised')
})
