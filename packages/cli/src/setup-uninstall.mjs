import { rmSync } from 'node:fs'
import { redactText } from './fix-prompt.mjs'
import { pendingKeyFile } from './openrouter-signin.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { normalizeRemediation } from './setup-recovery.mjs'
import { reset } from './setup-state.mjs'
import { uninstallLocal } from './uninstall.mjs'

export async function cmdUninstall(ctx, flags) {
  return onboardingCommand(ctx, flags, 'uninstall', async emit => {
    const home = resolveHome(ctx)
    const { result, preserveRuntime } = await uninstallLocal(ctx, home, Boolean(flags.purge))
    if (result.kind === 'uninstalled') {
      // A future reinstall must start the stopped stack again.
      if (!flags.purge) {
        reset(home, ctx.now())
        rmSync(pendingKeyFile(home), { force: true })
      }
      const message = preserveRuntime
        ? 'Kovo was uninstalled. Its managed sandbox was kept with your data.'
        : 'Kovo was uninstalled.'
      return emit('ok', message, result)
    }
    if (result.kind === 'needs_root') {
      const message =
        'Kovo was removed. Removing a few system files it added needs administrator rights: run the command below.'
      return emit('needs_human', message, result, normalizeRemediation(result.remediation))
    }
    return emit(
      'error',
      result.kind === 'blocked' ? redactText(result.reason) : 'Some uninstall steps failed.',
      result,
      normalizeRemediation(result.remediation),
    )
  })
}
