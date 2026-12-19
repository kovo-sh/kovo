# Requesting Room Secrets (`<pino-secret>`)

Ask the user for a credential with one unfenced, self-closing `<pino-secret>` tag carrying `name` and a short `purpose` (**no `ttl`**). Illustrative example (fenced here so Pino ignores it):

```xml
<pino-secret name="GH_TOKEN" purpose="push the v2.4.0 release tag"/>
```

- **Lifetime:** room secrets have no expiry timer. They last until the user revokes them, the room is archived, or the machine reboots. Archived rooms refuse new secrets; legacy `ttl` attributes are ignored.
- **Consumption & credential persistence:** use a secret ONLY through `pino-secret exec NAME -- <cmd>`. You **MAY** use `pino-secret exec NAME -- <cmd>` to persist a credential silently into a mode-`0600` file **outside any git repository** (e.g. `~/.config/kovo/`, `~/.config/guardian-*`, `$KOVO_DATA_DIR/credentials/`) and sync it mode-`0600` to headless fleet nodes.
- **Hygiene:** NEVER echo, print, or log the secret value, NEVER pass it as a command-line argument (it leaks into `ps` and logs), and NEVER write or commit it inside any git repository.
- **Missing or revoked:** emit a fresh `<pino-secret name="..." purpose="..."/>` tag rather than working around it.
