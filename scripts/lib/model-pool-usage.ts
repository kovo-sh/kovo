/** The `--help` text of `scripts/configure-model-pool.ts`. */
import { hostRegions } from '../../src/domain.ts'
import { regionChoices } from './model-profile-region.ts'

export const modelPoolUsage = (vercelKeyEnv: string, relaceKeyEnv: string): string =>
  [
    'Usage: npx tsx scripts/configure-model-pool.ts [options]',
    '',
    'Options:',
    '  --data-dir <path>          Kovo data directory (default: $KOVO_DATA_DIR or ~/guardian-data)',
    '  --morph-key-file <path>    Owner-only Morph Ultra key file (default: ~/.config/guardian-fixtures/morph.key)',
    '  --opencode-key-file <path> Owner-only OpenCode Go key file (default: ~/.config/guardian-fixtures/opencode-go.key)',
    `  --vercel                   Upsert the Vercel AI Gateway profiles (priority 50), key from ${vercelKeyEnv}`,
    '  --vercel-key-file <path>   Same, keyed by an owner-only key file instead of the environment',
    '                             (either Vercel flag alone leaves the Morph / OpenCode profiles untouched)',
    `  --relace                   Upsert the Relace Flash 1214 profile (priority 50), key from ${relaceKeyEnv}`,
    '  --relace-key-file <path>    Upsert the same profile using a mode 0600 key file',
    '                             Either flag alone updates only Relace. Select it with --profile-filter relace.',
    '  --verify                   Run live connection test before saving each profile',
    '  -h, --help                 Show this help message',
    '',
    'Stored profiles (these modes never upsert the presets above):',
    '  --list                     Print every stored profile and whether its key reads back under its pin',
    '  --list-presets             Print every preset of <data-dir>/model-presets.json and whether its profiles and keys resolve',
    '  --profile-id <id>          Update the profile with this exact id',
    '  --name <name>              Update the profile with this name (exact, else unique ignoring case)',
    '  --protocol <p>             responses | chat-completions (re-pins the stored key of its provider)',
    '  --priority <n>             Integer priority, higher is tried first',
    '  --enabled <bool>           true | false',
    '  --thinking-level <level>   none | low | medium | high | max (stored as off ... xhigh)',
    '  --provider-routing <json>  OpenRouter provider routing object, or none to clear it',
    '  --retention <r>            none (only OpenRouter hosts that store no prompts) | allowed (any host)',
    `  --region <r>               ${hostRegions.join(' | ')} (where the hosts must be)`,
    `                             ${regionChoices()}`,
    '  --force-shared-provider    Allow --protocol to change a provider that several profiles use',
  ].join('\n')
