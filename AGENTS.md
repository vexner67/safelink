# Project instructions

## Frontend
Use plain HTML and vanilla JavaScript with native browser defaults. Minimal CSS for centered layout, spacing, sizing and full text wrapping is approved. Keep native browser typography, colors and controls; do not add decorative styling, fonts, images or animation unless requested.

Visual references: Berkshire Hathaway, Craigslist and CNN Lite. Prefer a compact document with a centered masthead, native horizontal rules and links, aligned label/control rows and mobile stacking. Keep preview changes local until user approval.

## Deployment
The production server is `31.57.28.32`. Use the SSH key already available on the local device; never copy private keys or credentials into this repository. Inspect the server for its existing application directory, service manager and reverse proxy before deploying. Preserve server configuration, encryption keys and persistent uploaded files. Frontend assets are embedded in the Go binary and deploy together with the backend. When deployment is requested, use this server rather than asking again for the hosting destination.

Verified SSH access: `ssh -i ~/.ssh/freenet-prod_ed25519 -o IdentitiesOnly=yes root@31.57.28.32`. Existing application directory: `/opt/safelink`. Existing Docker containers: `safelink-safelink-1`, `safelink-antivirus-1`, `safelink-caddy`.

Production URL: `https://safelink.vexner.tech`. Releases live under `/opt/safelink/releases/<commit>`; `/opt/safelink/current` points to the active release. Persistent environment file: `/opt/safelink/shared/.env`. Compose project name: `safelink`; deploy the `safelink` service preserving named data volumes. The old production stack still has a sidecar; remove that orphan only during the approved E2EE deployment. Caddy configuration: `/etc/safelink/Caddyfile`. Never print the environment file or replace its secrets.

## End-to-end encryption
The user explicitly replaced antivirus with browser E2EE. Do not restore scanners or scan-readiness dependencies. New file contents, names and original sizes are encrypted in the browser with Web Crypto. Keys remain only in URL fragments; passwords never go to the new upload API. Preserve legacy reads and the original master key for old records, without describing them as E2EE. New empty stores require no server key.

Before deployment require make check, browser crypto tests and byte-exact protected/unprotected browser transfers. Check that names, passwords, plaintext and key fragments are absent from server storage/network requests, and verify tamper rejection. On an approved production migration remove the old orphan sidecar container while preserving every persistent volume and legacy key. Never deploy these local preview changes until the user approves.

Local preview: `docker compose --env-file work/local-preview.env -f compose.yaml -f work/local-preview.override.yaml -p safelink-preview up --build -d --remove-orphans safelink`, URL http://127.0.0.1:8787. The existing external file-data volume must be preserved.
