FROM python:3.12-slim

# postgresql-client gives us psql; openssh-client gives us ssh and
# ssh-keygen; sshpass hands a password to ssh for a node's *first*
# connection, during the key bootstrap. None of them needs to be run
# as root at runtime except for the SSH key.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      postgresql-client \
      openssh-client \
      sshpass \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml ./
COPY ha_control ./ha_control
RUN pip install --no-cache-dir .

RUN mkdir -p /etc/ha-control /etc/ha-control/secrets /var/lib/ha-control /backups
VOLUME ["/backups", "/etc/ha-control/secrets", "/var/lib/ha-control"]

ENV HA_CONTROL_CONFIG=/etc/ha-control/cluster.yaml

# The commit this image was built from. /healthz reports it, so the
# deploy check can wait for the new container instead of being
# answered by the old one.
ARG GIT_SHA=unknown
ENV HA_CONTROL_REVISION=${GIT_SHA}

EXPOSE 8080

# The container runs the read-only status API. The CLI is invoked with
# `docker exec ha-control ha-control <command>` when a switch or a
# topology change is needed.
CMD ["python", "-m", "ha_control.api"]
