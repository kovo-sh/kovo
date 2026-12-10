/**
 * Test-side adapters for the shared disposable-handle primitives: teardown is bound to the test's `t.after`,
 * so a listener or process group can never outlive the test that created it.
 */
import type { RequestListener, Server } from 'node:http'
import type { TestContext } from 'node:test'
import type { TeardownHost } from '../../src/server/core/fx/run-scope.ts'
import {
  listenDisposable as listenOnHost,
  spawnDisposable as spawnOnHost,
  type DisposableChild,
  type DisposableListener,
  type ListenDisposableOptions,
  type SpawnDisposableOptions,
} from '../../src/server/runtime/disposable-handles.ts'

export type {
  DisposableChild,
  DisposableListener,
} from '../../src/server/runtime/disposable-handles.ts'

/** Map `TeardownHost.defer` onto `t.after` (runs after the test, even when it fails). */
export function fromTest(t: Pick<TestContext, 'after'>): TeardownHost {
  return { defer: fn => t.after(fn) }
}

export function listenDisposable(
  t: Pick<TestContext, 'after'>,
  handlerOrServer: RequestListener | Server,
  opts?: ListenDisposableOptions,
): Promise<DisposableListener> {
  return listenOnHost(fromTest(t), handlerOrServer, opts)
}

export function spawnDisposable(
  t: Pick<TestContext, 'after'>,
  cmd: string,
  args: readonly string[],
  opts?: SpawnDisposableOptions,
): DisposableChild {
  return spawnOnHost(fromTest(t), cmd, args, opts)
}
