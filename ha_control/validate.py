"""Input validation for every value that reaches a shell, a DSN or SQL.

The control plane builds three kinds of strings out of operator input:

- **remote shell commands**, run over SSH as root;
- **libpq keyword/value DSNs**, where a space starts a new keyword;
- **SQL**, for slot names, database names and roles.

A node name, a host or an SSH user that carries a space, a quote, a
`;` or a leading `-` can turn any of those into something else: a
second shell command, an `sslmode=disable` appended to a DSN, or an
ssh option such as `-oProxyCommand=...`. So every such value is
checked against a narrow allow-list *where it enters the program* -
the YAML seed, the encrypted store, the API and the CLI - and the
places that build commands quote it as well. Validation is the wall;
the quoting is the second wall behind it.
"""
from __future__ import annotations

import ipaddress
import re

# A node name ends up in a file name, a replication slot name, a log
# line and a shell command. Slot names only allow [a-z0-9_], so the
# slot is derived separately (see `slot_name`).
NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

# RFC 1123 host names: labels of letters, digits and hyphens, never
# starting or ending with a hyphen.
_HOST_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
HOSTNAME_RE = re.compile(rf"^{_HOST_LABEL}(\.{_HOST_LABEL})*\.?$")

# A POSIX user name, as useradd accepts it.
UNIX_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

# An unquoted PostgreSQL identifier. Quoted identifiers could hold
# more, but the control plane has no reason to accept them and every
# extra character is one more thing to get the quoting right for.
PG_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")

# A container or swarm service name, as Docker accepts it.
SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

# An absolute path without anything a shell would interpret.
SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{0,4095}$")


class ValidationError(ValueError):
    """A value is not safe to use."""


def node_name(value: str) -> str:
    v = str(value or "").strip()
    if not NODE_NAME_RE.fullmatch(v):
        raise ValidationError(
            f"node name {value!r} is not valid: use letters, digits, '.', "
            "'_' and '-', starting with a letter or digit (at most 63)"
        )
    return v


def host(value: str) -> str:
    """A host name, an IPv4 address or an IPv6 address."""
    v = str(value or "").strip()
    if not v:
        raise ValidationError("the host is required")
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if len(v) <= 253 and HOSTNAME_RE.fullmatch(v):
        return v
    raise ValidationError(
        f"host {value!r} is not a valid host name or IP address"
    )


def port(value) -> int:
    try:
        p = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"port {value!r} is not a number") from None
    if not 1 <= p <= 65535:
        raise ValidationError(f"port {p} is not between 1 and 65535")
    return p


def unix_user(value: str) -> str:
    v = str(value or "").strip()
    if not UNIX_USER_RE.fullmatch(v):
        raise ValidationError(f"{value!r} is not a valid system user name")
    return v


def pg_ident(value: str, what: str = "identifier") -> str:
    v = str(value or "").strip()
    if not PG_IDENT_RE.fullmatch(v):
        raise ValidationError(
            f"{what} {value!r} is not valid: use letters, digits and '_', "
            "starting with a letter or '_' (at most 63)"
        )
    return v


def service(value: str) -> str:
    v = str(value or "").strip()
    if not SERVICE_RE.fullmatch(v):
        raise ValidationError(f"{value!r} is not a valid service name")
    return v


def safe_path(value: str, what: str = "path") -> str:
    v = str(value or "").strip()
    if not SAFE_PATH_RE.fullmatch(v) or "/../" in f"{v}/":
        raise ValidationError(
            f"{what} {value!r} must be an absolute path of letters, digits, "
            "'.', '_', '-' and '/'"
        )
    return v


def slot_name(node: str) -> str:
    """The physical replication slot for a node.

    Slot names may only hold lower-case letters, digits and '_', so a
    valid node name such as `standby-1.dc2` is folded into that set.
    """
    base = re.sub(r"[^a-z0-9_]", "_", node_name(node).lower())
    return f"{base}_slot"[:63]


# A Debian cluster name: part of /etc/postgresql/<major>/<name>, of the
# data directory and of the systemd unit postgresql@<major>-<name>.
PG_CLUSTER_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,31}$")


def pg_cluster(value: str) -> str:
    v = str(value or "").strip()
    if not PG_CLUSTER_RE.fullmatch(v):
        raise ValidationError(
            f"cluster name {value!r} must be lower-case letters, digits and "
            "'_' (at most 32), starting with a letter or digit")
    return v


def cluster_title(value: str) -> str:
    """What people call the cluster: one short line, or nothing."""
    s = " ".join(str(value or "").split())
    if len(s) > 60:
        raise ValidationError("the cluster's name can be at most 60 characters")
    if not s.isprintable():
        raise ValidationError("the cluster's name has a character that "
                              "can't be shown")
    return s


def cidr(value: str) -> str:
    """A network in CIDR form, never one that matches every address."""
    try:
        net = ipaddress.ip_network(str(value or "").strip(), strict=False)
    except ValueError:
        raise ValidationError(f"{value!r} is not a CIDR") from None
    if net.prefixlen == 0:
        raise ValidationError(f"{value} matches every address; name the "
                              "networks instead")
    return str(net)


MESH_NETS = (ipaddress.ip_network("100.64.0.0/10"),
             ipaddress.ip_network("fd7a:115c:a1e0::/48"))


def mesh_ip(value: str) -> str:
    """An address Tailscale hands out: 100.64.0.0/10 or its IPv6 range."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        raise ValidationError(f"{value!r} is not an IP address") from None
    if not any(ip in net for net in MESH_NETS if net.version == ip.version):
        raise ValidationError(f"{value} is not a Tailscale address "
                              "(100.64.0.0/10 or fd7a:115c:a1e0::/48)")
    return str(ip)


NETWORKS = ("lan", "tailnet", "public")
RUNTIMES = ("host", "container", "swarm")


def runtime(value) -> str | None:
    """How PostgreSQL runs on a node: on the host (bare metal or a VM),
    in a plain Docker container, or as a Docker Swarm service."""
    v = str(value or "").strip().lower()
    if not v:
        return None
    if v in ("bare-metal", "baremetal", "vm"):
        v = "host"
    if v == "docker":
        v = "container"
    if v not in RUNTIMES:
        raise ValidationError(f"{value!r} is not a runtime; use one of "
                              + ", ".join(RUNTIMES))
    return v

# Private networks (RFC 1918, IPv6 ULA). Python's `is_private` also
# counts documentation and reserved ranges, which are not a LAN.
LAN_NETS = (ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("fc00::/7"))


def address_kind(value) -> str:
    """lan, tailnet, public, local or name - what kind of address."""
    try:
        ip = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return "name"
    if any(ip in net for net in MESH_NETS if net.version == ip.version):
        return "tailnet"
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return "local"
    if any(ip in net for net in LAN_NETS if net.version == ip.version):
        return "lan"
    return "public"


def network(value) -> str | None:
    """How a node talks to the others: over the LAN, the tailnet or the
    internet (public addresses). Empty means automatic."""
    v = str(value or "").strip().lower()
    if not v or v == "auto":
        return None
    if v not in NETWORKS:
        raise ValidationError(f"{value!r} is not a network; use one of "
                              + ", ".join(NETWORKS) + " or auto")
    return v


def tailscale_tag(value: str) -> str:
    v = str(value or "").strip()
    if not re.fullmatch(r"tag:[a-z0-9][a-z0-9-]{0,62}", v):
        raise ValidationError(f"{value!r} is not a Tailscale tag (tag:name, "
                              "lower-case letters, digits and dashes)")
    return v
