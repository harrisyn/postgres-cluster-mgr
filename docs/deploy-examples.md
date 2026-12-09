# Deployment examples

`deploy/docker-compose.yml` is the generic starting point (see the
[README](../README.md)). This page has other ways to run the same container.

- [`docker run`](#docker-run)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Example: Traefik on Dokploy, with continuous deployment](#example-traefik-on-dokploy-with-continuous-deployment)

Whatever you use, keep these the same: the three volumes (secrets, state,
backups), a writable `HA_CONTROL_PGPASSFILE` inside the secrets volume, a
store key, and (if you use them) the seed files mounted read-only by
**absolute path**.

## `docker run`

```bash
docker volume create ha-control-secrets
docker volume create ha-control-state
docker volume create ha-control-backups

docker run -d --name ha-control --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  --env-file /etc/ha-control/ha-control.env \
  -e HA_CONTROL_STORE=/var/lib/ha-control/cluster.db.enc \
  -e HA_CONTROL_PGPASSFILE=/etc/ha-control/secrets/pgpass \
  -e HA_CONTROL_PGPASSFILE_SEED=/etc/ha-control/pgpass \
  -e HA_CONTROL_BACKUP_DIR=/backups \
  -v ha-control-secrets:/etc/ha-control/secrets \
  -v ha-control-state:/var/lib/ha-control \
  -v ha-control-backups:/backups \
  ghcr.io/harrisyn/postgres-cluster-mgr:latest
```

`/etc/ha-control/ha-control.env` holds the values from `deploy/.env.example`
(chmod 600). To import existing servers or a database password on first
start, add `-v /etc/ha-control/cluster.yaml:/etc/ha-control/cluster.yaml:ro`
and `-v /etc/ha-control/pgpass:/etc/ha-control/pgpass:ro`.

To build the image yourself: `docker build -t ha-control .` in the
repository root, then use `ha-control` as the image name.

## Behind a reverse proxy

Set `HA_CONTROL_TRUST_PROXY=1` so the app takes the client address and
protocol from the proxy's headers. Only do this when the proxy is the only
way in: otherwise a client could forge the headers.

**Caddy** (automatic HTTPS):

```
ha.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**nginx:**

```nginx
server {
    listen 443 ssl http2;
    server_name ha.example.com;
    ssl_certificate     /etc/letsencrypt/live/ha.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/ha.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

**Traefik** labels on the service (no published port needed):

```yaml
    labels:
      - traefik.enable=true
      - traefik.http.services.ha-control.loadbalancer.server.port=8080
      - traefik.http.routers.ha-control.rule=Host(`ha.example.com`)
      - traefik.http.routers.ha-control.entrypoints=websecure
      - traefik.http.routers.ha-control.tls.certresolver=letsencrypt
```

Use a certificate resolver your Traefik actually has. Traefik logs
`Router uses a nonexistent certificate resolver` otherwise.

Consider an IP allow-list or SSO in front of the console as well. It can
promote a primary.

## Example: Traefik on Dokploy, with continuous deployment

This is the setup the maintainers run, kept as a worked example. The
compose is in
[`deploy/examples/dokploy-traefik/docker-compose.yml`](../deploy/examples/dokploy-traefik/docker-compose.yml).
It differs from the generic one in a few ways: it joins Dokploy's Traefik
network instead of publishing a port, it lists every variable explicitly
with `${VAR:-default}`, and it mounts the host's `/root/.ssh` read-only.

### The CI pipeline

A push to `main` runs `.github/workflows/build-and-deploy.yml`:

1. **build** the image and push it to `ghcr.io/<owner>/<repo>:latest`
   (and `:<sha>` for traceability);
2. **test** that the package imports, the CLI parses, and `cluster.yaml`
   is valid;
3. **deploy** by calling Dokploy's compose deploy webhook
   (`POST <dokploy>/api/deploy/compose/<refreshToken>`), then wait until
   `/healthz` reports the new revision.

Forks: if you don't use Dokploy, remove or adapt the deploy job. The
build job is enough to publish your own image.

| Repository secret | Purpose |
| --- | --- |
| `DOKPLOY_URL` | the base URL of the Dokploy instance |
| `DOKPLOY_REFRESH_TOKEN` | the compose's `refreshToken` |
| `DOKPLOY_STATUS_URL` | the app's public URL, to verify the deploy (optional) |
| `HA_CONTROL_UI_USERNAME`, `HA_CONTROL_UI_PASSWORD` | let the deploy check sign in and verify `/api/status` (optional) |

### Dokploy specifics

- **Force a recreate.** The webhook only redeploys. It doesn't rebuild, and
  Dokploy's deploy command doesn't pass `--force-recreate`, so a new
  `:latest` digest is pulled but the old container keeps running. Add
  `--force-recreate` to the compose's command in Dokploy.
- **A raw compose is stored in Dokploy.** Changing the file in the
  repository doesn't change what Dokploy runs. Update the compose in
  Dokploy too.
- **Auto deploy and the refresh token** must both be set on the compose,
  or the webhook answers "Automatic deployments are disabled for this
  compose".
- **JSON columns must be arrays.** An empty object in `serviceNetworks`
  makes the deploy fail with `serviceNetworks.flatMap is not a function`.
- **Mount files by absolute path.** A relative source (`./cluster.yaml`)
  that isn't in the compose's own directory becomes an empty directory, and
  the app fails with `IsADirectoryError` while the healthcheck still
  passes. `/readyz` catches this.

The `sql/` directory holds the one-off scripts used to make these changes
in Dokploy's database (`set-refresh-token.sh`, `enable-autodeploy.sh`,
`fix-compose-json-columns.sh` and others). They are specific to that
installation: read them before reusing them. Remember that `psql -c` does
not expand `:variables`. Use a heredoc with `format()` and `\gexec`
instead.
