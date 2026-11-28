# Project instructions

## Frontend
Use plain HTML and vanilla JavaScript with native browser defaults. Do not add custom CSS, fonts, images or animation unless requested.

## Deployment
The production server is `31.57.28.32`. Use the SSH key already available on the local device; never copy private keys or credentials into this repository. Inspect the server for its existing application directory, service manager and reverse proxy before deploying. Preserve server configuration, encryption keys and persistent uploaded files. Frontend assets are embedded in the Go binary and deploy together with the backend. When deployment is requested, use this server rather than asking again for the hosting destination.

Verified SSH access: `ssh -i ~/.ssh/freenet-prod_ed25519 -o IdentitiesOnly=yes root@31.57.28.32`. Existing application directory: `/opt/safelink`. Existing Docker containers: `safelink-safelink-1`, `safelink-antivirus-1`, `safelink-caddy`.

Production URL: `https://safelink.vexner.tech`. Releases live under `/opt/safelink/releases/<commit>`; `/opt/safelink/current` points to the active release. Persistent environment file: `/opt/safelink/shared/.env`. Compose project name: `safelink`; deploy only the `safelink` service with `--no-deps` to preserve the existing antivirus service and named data volumes. Caddy configuration: `/etc/safelink/Caddyfile`. Never print the environment file or replace its secrets.
