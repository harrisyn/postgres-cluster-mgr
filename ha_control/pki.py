"""A small internal certificate authority for the cluster.

`sslmode=verify-full` needs every PostgreSQL server to present a
certificate that a CA the client trusts has signed, for the exact
address the client dials. Most clusters reach their nodes by private
IP, which no public CA will sign, so the control plane can run its own:

    ha-control tls init-ca            # once
    ha-control tls issue --all        # a server certificate per node
    ha-control tls status             # what exists, and when it expires

The CA key never leaves the control plane. Node keys are generated
here and handed to the node by the provisioning step (or copied by
hand); each node's certificate names its `host`, its `public_host` and
its node name as subject alternative names, so verify-full succeeds
whichever of those a client uses.

Keys are ECDSA P-256 (fast, small, supported by every libpq with
OpenSSL 1.0.2+). Files are written 0600 into a 0700 directory under the
credential store, and an existing CA is never overwritten without an
explicit `force`.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import validate as v

CA_DAYS = 3650
LEAF_DAYS = 397  # the longest lifetime browsers still accept; a habit worth keeping
RENEW_WITHIN_DAYS = 30


class PKIError(RuntimeError):
    """The certificate authority cannot do what was asked."""


def pki_dir() -> Path:
    raw = os.environ.get("HA_CONTROL_PKI_DIR", "").strip()
    if raw:
        return Path(raw)
    secrets = os.environ.get("HA_CONTROL_SSH_SECRET_DIR",
                             "/etc/ha-control/secrets").strip()
    return Path(secrets) / "pki"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _write_private(path: Path, data: bytes) -> None:
    """Write a file that only the owner can read, without a window
    where it exists with looser permissions."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _write_public(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@dataclass
class CertInfo:
    path: str
    subject: str
    not_after: str
    days_left: int
    sans: list[str]

    @property
    def needs_renewal(self) -> bool:
        return self.days_left <= RENEW_WITHIN_DAYS


def describe(path: Path) -> CertInfo:
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    try:
        ext = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        sans = [str(n.value) for n in ext]
    except x509.ExtensionNotFound:
        sans = []
    left = (cert.not_valid_after_utc - _now()).days
    return CertInfo(
        path=str(path),
        subject=cert.subject.rfc4514_string(),
        not_after=cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_left=left,
        sans=sans,
    )


class CA:
    def __init__(self, root: Path | None = None):
        self.root = Path(root) if root else pki_dir()

    @property
    def cert_path(self) -> Path:
        return self.root / "ca.crt"

    @property
    def key_path(self) -> Path:
        return self.root / "ca.key"

    def node_paths(self, node: str) -> tuple[Path, Path]:
        name = v.node_name(node)
        return (self.root / "nodes" / f"{name}.crt",
                self.root / "nodes" / f"{name}.key")

    def exists(self) -> bool:
        return self.cert_path.is_file() and self.key_path.is_file()

    def init(self, cluster_name: str = "ha-control", force: bool = False) -> CertInfo:
        if self.exists() and not force:
            raise PKIError(
                f"a CA already exists in {self.root}. Replacing it makes every "
                "certificate it issued untrusted; pass force to do it anyway"
            )
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ha-control"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{cluster_name} CA"),
        ])
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=CA_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0),
                           critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        _write_private(self.key_path, _key_pem(key))
        _write_public(self.cert_path, cert.public_bytes(serialization.Encoding.PEM))
        return describe(self.cert_path)

    def _load(self):
        if not self.exists():
            raise PKIError(f"no CA in {self.root}; run 'ha-control tls init-ca' first")
        key = serialization.load_pem_private_key(self.key_path.read_bytes(), None)
        cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
        return key, cert

    def issue_server(self, node: str, hosts: list[str]) -> CertInfo:
        """A server certificate for `node`, valid for every name in `hosts`."""
        ca_key, ca_cert = self._load()
        name = v.node_name(node)
        sans: list[x509.GeneralName] = []
        seen: set[str] = set()
        for h in [*hosts, name]:
            h = v.host(h)
            if h in seen:
                continue
            seen.add(h)
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(h)))
            except ValueError:
                sans.append(x509.DNSName(h.rstrip(".")))
        key = ec.generate_private_key(ec.SECP256R1())
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ha-control"),
                x509.NameAttribute(NameOID.COMMON_NAME, name),
            ]))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=LEAF_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                           critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, key_encipherment=False,
                key_cert_sign=False, crl_sign=False, content_commitment=False,
                data_encipherment=False, key_agreement=True,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        crt, keyp = self.node_paths(name)
        _write_private(keyp, _key_pem(key))
        _write_public(crt, cert.public_bytes(serialization.Encoding.PEM))
        return describe(crt)

    def status(self, nodes: list[str]) -> dict:
        out: dict = {"dir": str(self.root), "ca": None, "nodes": {}}
        if self.cert_path.is_file():
            out["ca"] = describe(self.cert_path).__dict__
        for n in nodes:
            crt, _ = self.node_paths(n)
            out["nodes"][n] = describe(crt).__dict__ if crt.is_file() else None
        return out


def node_hosts(node) -> list[str]:
    """Every address a client may use to reach a node."""
    return [h for h in dict.fromkeys((node.host, node.public_host,
                                      getattr(node, "mesh_ip", None),
                                      getattr(node, "private_ip", None))) if h]
