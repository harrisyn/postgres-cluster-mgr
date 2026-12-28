"""Describe a PostgreSQL container so that a newer one can take its place.

Everything comes from `docker inspect` of the container in use, so the
new one keeps the ports, networks and names in them, limits, extra
mounts, variables and command. Two descriptions are made of it: the
temporary container the copy is made in, and the final one.
"""
from __future__ import annotations

import copy
import re
import shlex

COMPOSE = "com.docker.compose."
SWARM = "com.docker.swarm."
# Said by the image, or only for the first start with an empty folder.
IMAGE_ENV = {"PATH", "GOSU_VERSION", "LANG", "PG_MAJOR", "PG_VERSION", "PG_SHA256",
             "PGDATA", "DOCKER_PG_LLVM_DEPS"}
FIRST_START = {"POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE", "POSTGRES_USER",
               "POSTGRES_USER_FILE", "POSTGRES_DB", "POSTGRES_DB_FILE",
               "POSTGRES_INITDB_ARGS", "POSTGRES_INITDB_ARGS_FILE",
               "POSTGRES_INITDB_WALDIR", "POSTGRES_HOST_AUTH_METHOD"}


class RecreateError(RuntimeError):
    """This container can not be replaced safely."""


def env_of(config: dict) -> dict[str, str]:
    return dict(e.split("=", 1) for e in config.get("Env") or [] if "=" in e)


def major_of(image: dict) -> int | None:
    try:
        return int(env_of(image.get("Config") or {}).get("PG_MAJOR", ""))
    except ValueError:
        return None


def suggest_image(ref: str, old: int, new: int) -> str | None:
    """The same image for another major: `postgres:16.4-alpine` ->
    `postgres:18-alpine`, `pgvector/pgvector:pg16` -> `:pg18`."""
    ref = ref.split("@", 1)[0]
    name, sep, tag = ref.rpartition(":")
    if not sep or "/" in tag:
        return None
    if name.split("/")[-1] == "postgres" and re.fullmatch(r"latest|alpine|bookworm|trixie", tag):
        return f"{name}:{new}" + ("" if tag == "latest" else f"-{tag}")
    m = re.fullmatch(rf"(pg|v)?{old}(?:\.\d+)?(-[A-Za-z0-9_.-]+)?", tag)
    if not m:
        return None
    rest = m.group(2) or ""
    # A dated or versioned OS ("-alpine3.19") may not exist for the new one.
    rest = re.sub(r"^(-alpine)[\d.]+$", r"\1", rest)
    return f"{name}:{m.group(1) or ''}{new}{rest}"


def data_mount(inspect: dict, data_dir: str) -> dict | None:
    """The mount PostgreSQL's data is on, or None (inside the container)."""
    best = None
    for m in inspect.get("Mounts") or []:
        dest = m.get("Destination", "").rstrip("/")
        if data_dir == dest or data_dir.startswith(dest + "/"):
            if best is None or len(dest) > len(best["Destination"]):
                best = m
    return best


def nested_mounts(inspect: dict, data_dir: str) -> list[str]:
    """Mounts inside the data folder (a separate disk for pg_wal, say)."""
    return [m["Destination"] for m in inspect.get("Mounts") or []
            if m.get("Destination", "").startswith(data_dir.rstrip("/") + "/")]


def target_of(image: dict) -> str:
    """Where the new image keeps its data, as far as a mount goes. From 18
    on that is /var/lib/postgresql, with a folder per version in it."""
    cfg = image.get("Config") or {}
    data = env_of(cfg).get("PGDATA") or "/var/lib/postgresql/data"
    for vol in sorted(cfg.get("Volumes") or {}, key=len, reverse=True):
        if data == vol or data.startswith(vol.rstrip("/") + "/"):
            return vol
    return data


def stem(name: str) -> str:
    """A name without the ending an earlier upgrade gave it."""
    return re.sub(r"-pg\d+$", "", name)


def names(inspect: dict, service: str, runtime: str, data_dir: str, old: int,
          new: int) -> dict:
    """What the pieces are called, and where the new data goes: a volume
    stays a volume, a folder of yours gets a sibling folder."""
    m = data_mount(inspect, data_dir)
    out = {"stage": f"{service}-pg{new}-copy", "retired": f"{service}-pg{old}-retired",
           "volume": None, "bind": None, "old_volume": None, "old_bind": None}
    if runtime == "swarm":
        out["retired"] = None
    if m and m.get("Type") == "bind":
        out["old_bind"] = m["Source"]
        out["bind"] = f"{stem(m['Source'].rstrip('/'))}-pg{new}"
    else:
        old_vol = (m or {}).get("Name") if (m or {}).get("Type") == "volume" else None
        out["old_volume"] = old_vol
        anonymous = not old_vol or re.fullmatch(r"[0-9a-f]{64}", old_vol)
        out["volume"] = f"{service if anonymous else stem(old_vol)}-pg{new}"
    return out


def problems(inspect: dict, data_dir: str) -> list[str]:
    """Why this container can not be replaced by us."""
    out = []
    c, h = inspect.get("Config") or {}, inspect.get("HostConfig") or {}
    if h.get("AutoRemove"):
        out.append("it was started with --rm, so stopping it deletes it, and there "
                   "would be no way back")
    if not env_of(c).get("PG_MAJOR"):
        out.append("its image is not built like the official PostgreSQL image, so we "
                   "do not know how to start a newer one")
    cmd = c.get("Cmd") or []
    if cmd and cmd[0] != "postgres" and not cmd[0].startswith("-"):
        out.append(f"it starts with a command of its own ({cmd[0]}), which may not "
                   "work with another version")
    ep = c.get("Entrypoint") or []
    if ep and not ep[0].endswith("docker-entrypoint.sh"):
        out.append(f"it starts with its own start script ({ep[0]})")
    nested = nested_mounts(inspect, data_dir)
    if nested:
        out.append(f"part of its data is on a disk of its own ({', '.join(nested)})")
    for a in cmd:
        if re.search(r"(data_directory|^-D)", a):
            out.append("its command says where the data is, so a new container would "
                       "open the old data")
            break
    return out


def _mounts(inspect: dict, data_dir: str) -> tuple[list, list]:
    """The other mounts, as given: (Binds, Mounts)."""
    m = data_mount(inspect, data_dir)
    skip = m["Destination"].rstrip("/") if m else None
    h = inspect.get("HostConfig") or {}

    def keep(dest: str) -> bool:
        return dest.rstrip("/") != skip
    binds = [b for b in h.get("Binds") or []
             if keep((b.split(":") + [""])[1])]
    mounts = [x for x in h.get("Mounts") or [] if keep(x.get("Target", ""))]
    return binds, mounts


def _base(inspect: dict, old_image: dict, image: str) -> dict:
    c = inspect.get("Config") or {}
    was = old_image.get("Config") or {}
    from_image = set(was.get("Env") or [])
    body = {"Image": image,
            "Env": [e for e in c.get("Env") or [] if e not in from_image
                    and e.split("=", 1)[0] not in IMAGE_ENV - {"LANG"}],
            "Labels": {k: v for k, v in (c.get("Labels") or {}).items()
                       if not k.startswith((COMPOSE, SWARM))
                       and (was.get("Labels") or {}).get(k) != v}}
    for k in ("User", "WorkingDir", "StopSignal", "Entrypoint", "Cmd"):
        if c.get(k) and c.get(k) != was.get(k):
            body[k] = c[k]
    if c.get("StopTimeout"):
        body["StopTimeout"] = c["StopTimeout"]
    return body


def stage_body(inspect: dict, old_image: dict, image: str, *, container_id: str,
               data_dir: str, source: str, target: str, superuser: str,
               password: str, initdb: list[str], port: int, options: dict) -> dict:
    """The container the copy is made in. It lives inside the network of
    the one in use, so the two reach each other on 127.0.0.1 and nothing
    else can reach the new one."""
    body = _base(inspect, old_image, image)
    body["Env"] = [e for e in body["Env"] if e.split("=", 1)[0] not in FIRST_START]
    body["Env"] += [f"POSTGRES_USER={superuser}", f"POSTGRES_PASSWORD={password}",
                    "POSTGRES_DB=postgres",
                    "POSTGRES_INITDB_ARGS=" + shlex.join(initdb)]
    cmd = list(body.get("Cmd") or ["postgres"])
    for k, val in {"port": port, "listen_addresses": "127.0.0.1", **options}.items():
        cmd += ["-c", f"{k}={val}"]
    body["Cmd"] = cmd
    body["Healthcheck"] = {"Test": ["NONE"]}
    binds, mounts = _mounts(inspect, data_dir)

    def wanted(dest: str) -> bool:      # those scripts are for an empty database
        return not dest.startswith("/docker-entrypoint-initdb.d")
    h = inspect.get("HostConfig") or {}
    body["HostConfig"] = {
        "NetworkMode": f"container:{container_id}",
        "Binds": [f"{source}:{target}"] + [b for b in binds
                                           if wanted((b.split(":") + [""])[1])],
        "Mounts": [m for m in mounts if wanted(m.get("Target", ""))],
        "ShmSize": h.get("ShmSize") or 0,
        "Tmpfs": h.get("Tmpfs") or {},
        "SecurityOpt": h.get("SecurityOpt"),
        "RestartPolicy": {"Name": "unless-stopped"},
        "LogConfig": h.get("LogConfig") or {},
    }
    return body


def final_body(inspect: dict, old_image: dict, image: str, *, data_dir: str,
               source: str, target: str) -> tuple[dict, list[str]]:
    """The container that takes over, and the `docker network connect`
    arguments for every network after the first."""
    body = _base(inspect, old_image, image)
    c = inspect.get("Config") or {}
    short = (inspect.get("Id") or "")[:12]
    for k in ("ExposedPorts", "Healthcheck", "Domainname", "Tty", "OpenStdin"):
        if c.get(k):
            body[k] = copy.deepcopy(c[k])
    if c.get("Hostname") and c["Hostname"] != short:
        body["Hostname"] = c["Hostname"]
    h = copy.deepcopy(inspect.get("HostConfig") or {})
    binds, mounts = _mounts(inspect, data_dir)
    h["Binds"], h["Mounts"] = [f"{source}:{target}"] + binds, mounts
    h.pop("ContainerIDFile", None)
    mode = h.get("NetworkMode") or "default"
    if mode.startswith(("host", "none", "container:")):
        body.pop("Hostname", None)
        body.pop("ExposedPorts", None)
    body["HostConfig"] = h
    connect = []
    if mode in ("default", "bridge") or mode.startswith(("host", "none", "container:")):
        first = "bridge" if mode in ("default", "bridge") else mode
    else:
        first = mode
    for name, ep in ((inspect.get("NetworkSettings") or {}).get("Networks") or {}).items():
        aliases = [a for a in ep.get("Aliases") or [] if a != short]
        ipam = {k: v for k, v in (ep.get("IPAMConfig") or {}).items() if v}
        if name == first or ep.get("NetworkID") == first:
            if name not in ("bridge", "host", "none"):
                body["NetworkingConfig"] = {"EndpointsConfig": {
                    name: {"Aliases": aliases, "IPAMConfig": ipam or None}}}
            continue
        args = [x for a in aliases for x in ("--alias", a)]
        if ipam.get("IPv4Address"):
            args += ["--ip", ipam["IPv4Address"]]
        if ipam.get("IPv6Address"):
            args += ["--ip6", ipam["IPv6Address"]]
        connect.append(shlex.join([*args, name]))
    return body, connect


def restart_policy(inspect: dict) -> str:
    r = (inspect.get("HostConfig") or {}).get("RestartPolicy") or {}
    name = r.get("Name") or "no"
    if name == "on-failure" and r.get("MaximumRetryCount"):
        return f"on-failure:{int(r['MaximumRetryCount'])}"
    return name


def swarm_flags(service: dict, inspect: dict, data_dir: str, *, image: str,
                source: str, bind: bool, target: str) -> tuple[str, str]:
    """`docker service update` flags for the switch, and for the way back.
    The service itself stays: its name, ports, networks and secrets do."""
    spec = ((service.get("Spec") or {}).get("TaskTemplate") or {}).get("ContainerSpec") or {}
    was = spec.get("Image") or (inspect.get("Config") or {}).get("Image")
    m = data_mount(inspect, data_dir)
    kind = "bind" if bind else "volume"
    fwd, back = ["--image", image], ["--image", was]
    if m:
        old = m["Destination"]
        src = m["Source"] if m.get("Type") == "bind" else m.get("Name")
        fwd += ["--mount-rm", old]
        back += ["--mount-rm", target]
        # An anonymous volume can not be put back by leaving it out.
        back += ["--mount-add", f"type={m.get('Type')},source={src},target={old}"]
    else:
        back += ["--mount-rm", target]
    fwd += ["--mount-add", f"type={kind},source={source},target={target}"]
    for e in spec.get("Env") or []:
        if e.startswith("PGDATA="):
            fwd += ["--env-rm", "PGDATA"]
            back += ["--env-add", e]
    if m and m["Destination"].rstrip("/") == target.rstrip("/"):
        # The same place: replacing needs one flag, adding it again.
        fwd = [x for i, x in enumerate(fwd) if not (
            x == "--mount-rm" or (i and fwd[i - 1] == "--mount-rm"))]
        back = [x for i, x in enumerate(back) if not (
            x == "--mount-rm" or (i and back[i - 1] == "--mount-rm"))]
    return shlex.join(fwd), shlex.join(back)


def managed_by(inspect: dict) -> str | None:
    """Who will start this container again from its own description."""
    labels = (inspect.get("Config") or {}).get("Labels") or {}
    if labels.get(SWARM + "service.name"):
        return "swarm"
    if labels.get(COMPOSE + "project"):
        return "compose"
    return None


def snippet(image: str, source: str, target: str, bind: bool) -> str:
    """What the Compose file (or Dokploy) has to say from now on."""
    out = [f"image: {image}", "volumes:", f"  - {source}:{target}"]
    if not bind:
        out += ["", "# and at the end of the file:", "volumes:", f"  {source}:",
                "    external: true"]
    return "\n".join(out)
