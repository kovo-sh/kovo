---
trigger: glob
globs:
  - 'src/server/orchestration/telemetry/**'
  - 'src/server/storage/repos/telemetry*'
  - 'tests/telemetry-privacy.test.ts'
  - 'Dockerfile*'
description: 'Strictly opt-in, anonymous, server-side product telemetry privacy invariants (6 rules).'
---

# Telemetry privacy invariant

Kovo's product telemetry (`src/server/orchestration/telemetry/telemetry.ts`, hooks in `telemetry-hooks.ts`) is anonymous, server-side only, and **strictly opt-in**. Every change touching it must keep all 6 rules and pass `tests/telemetry-privacy.test.ts`.

1. **Default OFF, zero outbound requests until opt-in.** Persisted consent starts `unset`; only `enabled` sends. `KOVO_TELEMETRY=0|false|off|no`, `DO_NOT_TRACK=1|true|yes|on`, and `NODE_ENV=test` are hard kill-switches overriding consent. `isTelemetryActive()` is the single gate — never add a second send path.
2. **NEVER bake a PostHog project key into git.** `KOVO_POSTHOG_KEY` is injected only by official `kovo-sh/kovo` non-PR builds from the `KOVO_POSTHOG_KEY` GitHub Secret (`Dockerfile` `ARG KOVO_POSTHOG_KEY=""` → `ENV`). Forks, PRs, local builds, and dev checkouts stay inert (`configured: false`).
3. **NEVER send sensitive data:** no source code, repo names/URLs, target domains/URLs/paths, findings/titles/CWEs/endpoints/proofs, custom LLM endpoint URLs (provider normalizes to `"custom"`; model IDs only for public providers), API keys/tokens/cookies, GitHub usernames/emails, error messages/stack traces, or IPs (`$ip: null`, `$geoip_disable: true`, `$process_person_profile: false`).
4. **Allowlist only.** Only `kovo_onboarding_milestone` (`milestone` is one of `github_connected`, `repos_connected`, `model_configured`, `first_run_started`; plus repo-count bucket, provider class and normalized model ID), `kovo_telemetry_opted_in` (OS platform, deployment mode), and `kovo_run_completed` (outcome, mode, duration bucket, aggregate run and severity counts) may emit. Every event also carries `kovo_version`. The runtime sanitizer drops unknown keys and anything matching a URL, path, email, IP, or secret. Adding a property requires updating `EVENT_SCHEMAS`, the negative-control leak test, and this rule together.
5. **Anonymous, resettable ID.** `distinct_id` is a random `crypto.randomUUID()` created lazily on opt-in (never derived from host, MAC, username, IP, or project data), rotated by `resetTelemetryInstallId`, and deleted on opt-out.
6. **Never break a user flow.** No third-party SDK; one POST through the canonical `egressFetch` gateway (public HTTPS only, no redirects) with a 3s abort, fire-and-forget, errors swallowed.
