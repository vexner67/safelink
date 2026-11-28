# Project instructions

## Frontend
Use plain HTML and vanilla JavaScript with native browser defaults. Do not add custom CSS, fonts, images or animation unless requested.

## Deployment
The production server is `31.57.28.32`. Use the SSH key already available on the local device; never copy private keys or credentials into this repository. Inspect the server for its existing application directory, service manager and reverse proxy before deploying. Preserve server configuration, encryption keys and persistent uploaded files. Frontend assets are embedded in the Go binary and deploy together with the backend. When deployment is requested, use this server rather than asking again for the hosting destination.

Verified SSH access: `ssh -i ~/.ssh/freenet-prod_ed25519 -o IdentitiesOnly=yes root@31.57.28.32`. Existing application directory: `/opt/safelink`. Existing Docker containers: `safelink-safelink-1`, `safelink-antivirus-1`, `safelink-caddy`.

Production URL: `https://safelink.vexner.tech`. Releases live under `/opt/safelink/releases/<commit>`; `/opt/safelink/current` points to the active release. Persistent environment file: `/opt/safelink/shared/.env`. Compose project name: `safelink`; deploy only the `safelink` service with `--no-deps` to preserve the existing antivirus service and named data volumes. Caddy configuration: `/etc/safelink/Caddyfile`. Never print the environment file or replace its secrets.

## Antivirus deployment and verification
Use `scanner.DefaultMaxDatabaseAge` (7 days) consistently in the application, avcheck and managed clamd configuration. FreshClam checks official updates hourly; a failed update never disables scanning. Changes to scanner binaries, supervisor or clamd configuration require rebuilding and deploying BOTH `antivirus` and `safelink`, preserving all named volumes. The antivirus image also embeds Go scanner code, so rebuilding only the application leaves the old health policy active.

Do not report deployment complete based on HTTP 200 for `/` or `/healthz` alone. Require `/readyz` 200 and `antivirus_enabled=true`, `antivirus_ready=true`, then run `python3 scripts/check_antivirus.py --url https://safelink.vexner.tech` to verify clean byte-exact transfer, EICAR rejection and encrypted archive rejection. Do not run `--exercise-outage` on production. Never disable antivirus or silently accept unscanned files to pass deployment checks.
