/**
 * Rung-1 (<5s, $0) pin for the documented mountless `blindExecChallenge` template (`BLIND_EXEC_MINT_USAGE`): the lab
 * exec observer hooks only `sys_enter_execve` / `execveat`, so the command word the template runs must reach `execve`
 * even when it names no file. POSIX shells (dash, bash, busybox ash) resolve a slash-less command name by a PATH
 * `stat()` search and never call `execve` on a miss, so a slash-less template is unwitnessable; a command word with a
 * slash is handed to `execve` directly. The real `/bin/sh` (and `bash` when present) evaluates the host-minted
 * expression in a scratch cwd whose only executable is named by the evaluated value, under an empty PATH: the
 * documented template runs it by path (execve), the slash-less twin of the same expression never does.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { testExecObserver } from './helpers/lab-exec-observer.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  BLIND_EXEC_MINT_USAGE,
  blindExecChallengesOf,
  mintBlindExecChallenge,
} from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const unread = (): never => assert.fail('the mint never reads mail, sink or IdP planes')

/** The mountless template exactly as the usage text documents it. */
function documentedTemplate(): string {
  const m = /template: '(\.\/[^']*\{a1\}[^']*)'/.exec(BLIND_EXEC_MINT_USAGE)
  assert.ok(m, 'BLIND_EXEC_MINT_USAGE documents a mountless { template } example')
  return m[1]!
}

/** One host mint over a bound journal: the rendered expressions and their evaluated values. */
function mintPairs(template: string): readonly { expr: string; evaluated: string }[] {
  const journal = new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock())
  const state = {
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
    ...{ seq: 10, notes: new Map(), session: 'slashless-command-word' },
    signal: new AbortController().signal,
  } as unknown as RoundState
  mintBlindExecChallenge(
    {
      runId: 'run-slashless-command-word',
      planeCaptures: {
        kind: 'bound',
        port: {
          smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
          http: { exchanges: () => [], exchange: unread, telemetry: unread },
          oidc: { signedSnapshot: unread, read: unread },
          sensors: journal,
          execObserver: testExecObserver('streaming'),
        },
      },
    },
    state,
    { template },
  )
  const rec = blindExecChallengesOf(state).at(-1)!
  assert.equal(rec.channel.kind, 'host_exec_observer')
  return rec.pairs
}

const shells = ['/bin/sh', '/bin/bash'].filter(existsSync)

/** Where the target puts the field: it is the whole command, or it is appended to one (the script adds a separator). */
const CONTEXTS = [
  ['standalone', (expr: string) => expr],
  ['appended', (expr: string) => `true x; ${expr}`],
] as const

/** Runs `command` in a cwd holding one executable named `evaluated` (empty PATH); true when the shell ran it. */
function runsByExec(shell: string, command: string, evaluated: string): boolean {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-slashless-'))
  try {
    const marker = join(dir, 'ran')
    const bin = join(dir, evaluated)
    writeFileSync(bin, `#!/bin/sh\n: > '${marker}'\n`)
    chmodSync(bin, 0o755)
    const emptyPath = join(dir, 'empty-path')
    mkdirSync(emptyPath)
    try {
      execFileSync(shell, ['-c', command], {
        cwd: dir,
        env: { PATH: emptyPath },
        stdio: 'ignore',
      })
    } catch {
      // A slash-less PATH miss exits 127 ("not found"); the marker below is the witness either way.
    }
    return existsSync(marker)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('mountless blindExecChallenge: the documented command word reaches execve', () => {
  it('the documented template names its command word with a slash (never a PATH lookup)', () => {
    const template = documentedTemplate()
    const word = template.split(/\s/)[0]!
    assert.ok(word.startsWith('./'), `no leading separator: ${word}`)
    assert.ok(word.includes('/'), `the command word must contain a slash: ${word}`)
  })

  for (const shell of shells)
    for (const [context, commandOf] of CONTEXTS)
      it(`${shell}, ${context}: the documented expression execs the evaluated path; its slash-less twin never does`, () => {
        const template = documentedTemplate()
        for (const { expr, evaluated } of mintPairs(template)) {
          assert.equal(
            runsByExec(shell, commandOf(expr), evaluated),
            true,
            'slash path: handed to execve',
          )
          const slashless = expr.replace('./', '')
          assert.notEqual(slashless, expr)
          assert.equal(
            runsByExec(shell, commandOf(slashless), evaluated),
            false,
            'slash-less name: PATH search only, the cwd file is never exec-resolved',
          )
        }
      })

  for (const shell of shells)
    it(`${shell}: a leading separator is a syntax error when the field is the whole command`, () => {
      for (const { expr, evaluated } of mintPairs(documentedTemplate()))
        assert.equal(runsByExec(shell, `; ${expr}`, evaluated), false)
    })

  it('no documented example starts with a separator', () => {
    const { doc } = SDK_SURFACE_SPEC.mints.blindExecChallenge
    for (const text of [BLIND_EXEC_MINT_USAGE, doc]) assert.doesNotMatch(text, /['`]; ?(echo|\.\/)/)
  })
})
