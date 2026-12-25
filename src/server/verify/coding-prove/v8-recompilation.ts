/**
 * The process-wide V8 flag a proof realm needs (`layer: verify`). A leaf module: the CLI applies it at startup, before it
 * knows which command runs, so it must not load the prove host.
 */
import { setFlagsFromString } from 'node:v8'

let concurrentRecompilationDisabled = false

/**
 * Disable V8's background TurboFan/Maglev recompilation thread once per process: on Node 26 it races
 * `CompilationDependencies::Commit` across concurrent `node:vm` prove realms (fatal `shared_->object()` abort).
 * Idempotent; unexpected flag errors propagate (fail closed).
 */
export function disableConcurrentV8Recompilation(): true {
  if (!concurrentRecompilationDisabled) {
    setFlagsFromString('--no-concurrent-recompilation')
    concurrentRecompilationDisabled = true
  }
  return concurrentRecompilationDisabled
}
