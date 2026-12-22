"""The two cloud services, reduced to what a database server needs.

Each driver speaks one provider's REST API and answers in the same
shapes, so `cloud.py` never has to know which one it is talking to:

    region   {"id", "name", "zone"}: servers in one zone can share a
             private network
    size     {"id", "label", "dedicated", "cpus", "memory_gb",
             "disk_gb", "prices": {region: monthly price}, "currency"}
    server   {"id", "name", "ready", "public_ip", "private_ip",
             "region", "size", "ours"}

The address of the service is fixed here, redirects are not followed and
certificates are always checked: the key goes in a header, and must not
end up anywhere else. A request that creates something is never sent
twice, because a lost answer does not mean that nothing was made.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

TAG = "ha-control"
MAX_ANSWER = 16 * 1024 * 1024
KEY_RE = re.compile(r"[A-Za-z0-9_\-]{32,256}")


class CloudError(RuntimeError):
    """The cloud service refused, or cannot be reached."""

    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Driver:
    id = label = base = currency = ""
    image = ""
    # What the key has to be allowed to do, for the page.
    needs: tuple[str, ...] = ()

    def __init__(self, key: str) -> None:
        if not KEY_RE.fullmatch(key or ""):
            raise CloudError(f"that does not look like a key from {self.label}")
        self._key = key
        self._open = urllib.request.build_opener(_NoRedirect).open

    def __repr__(self) -> str:
        return f"<{type(self).__name__}>"

    def call(self, method: str, path: str, body: dict | None = None,
             **query) -> dict:
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        for attempt in range(4):
            req = urllib.request.Request(
                url, method=method,
                data=None if body is None else json.dumps(body).encode(),
                headers={"Authorization": f"Bearer {self._key}",
                         "Content-Type": "application/json",
                         "Accept": "application/json", "User-Agent": "ha-control"})
            try:
                with self._open(req, timeout=30) as res:
                    raw = res.read(MAX_ANSWER + 1)
                if len(raw) > MAX_ANSWER:
                    raise CloudError(f"{self.label} sent an answer that is too long")
                return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as exc:
                wait = exc.headers.get("Retry-After") or ""
                if method == "GET" and attempt < 3 and exc.code in (429, 502, 503, 504):
                    time.sleep(min(int(wait) if wait.isdigit() else 2 ** attempt, 20))
                    continue
                raise CloudError(self._explain(exc), exc.code) from None
            except (OSError, ValueError) as exc:
                if method == "GET" and attempt < 3:
                    time.sleep(2 ** attempt)
                    continue
                reason = getattr(exc, "reason", exc)
                raise CloudError(f"{self.label} does not answer ({reason})") from None
        raise CloudError(f"{self.label} does not answer")

    def _explain(self, exc: urllib.error.HTTPError) -> str:
        try:
            data = json.loads(exc.read(65536))
            err = data.get("error")
            said = (err.get("message") if isinstance(err, dict) else None) \
                or data.get("message") or ""
        except (OSError, ValueError, AttributeError):
            said = ""
        said = re.sub(r"\s+", " ", str(said).replace(self._key, "***"))[:300]
        if exc.code == 401:
            return f"{self.label} does not accept this key. It may have expired"
        if exc.code == 403:
            return (f"the key is not allowed to do this at {self.label}"
                    + (f": {said}" if said else ""))
        if exc.code == 429:
            return f"{self.label} says there were too many requests; try again later"
        return f"{self.label} said: {said or f'error {exc.code}'}"

    def pages(self, path: str, field: str, size: int, **query) -> list[dict]:
        out: list[dict] = []
        for page in range(1, 41):
            got = self.call("GET", path, per_page=size, page=page, **query)
            rows = got.get(field) or []
            out += rows
            if not rows or not self.more(got):
                break
        return out

    def more(self, answer: dict) -> bool:
        raise NotImplementedError


def _x(items: list[dict], **want) -> dict | None:
    return next((i for i in items if all(i.get(k) == w for k, w in want.items())), None)


def _same_key(a: str, b: str) -> bool:
    return a.split()[:2] == b.split()[:2]


class DigitalOcean(Driver):
    id, label, currency = "digitalocean", "DigitalOcean", "USD"
    base = "https://api.digitalocean.com/v2"
    image = "ubuntu-24-04-x64"
    needs = ("actions:read", "droplet:create", "droplet:delete", "droplet:read",
             "firewall:create", "firewall:read", "firewall:update", "image:read",
             "regions:read", "sizes:read", "snapshot:read", "ssh_key:create",
             "ssh_key:read", "tag:create", "tag:read", "vpc:create", "vpc:read")

    def more(self, answer: dict) -> bool:
        return bool(((answer.get("links") or {}).get("pages") or {}).get("next"))

    def check(self) -> None:
        """Every read the launch needs. A missing right shows up here."""
        for path in ("/droplets", "/vpcs", "/firewalls", "/account/keys", "/regions",
                     "/sizes"):
            self.call("GET", path, per_page=1)

    def catalog(self) -> dict:
        regions = [{"id": r["slug"], "name": r["name"], "zone": r["slug"]}
                   for r in self.pages("/regions", "regions", 200) if r.get("available")]
        sizes = []
        for s in self.pages("/sizes", "sizes", 200):
            if not s.get("available") or "gpu" in s["slug"]:
                continue
            kind = s.get("description") or ""
            sizes.append({
                "id": s["slug"], "label": kind, "dedicated": not s["slug"].startswith("s-"),
                "cpus": s["vcpus"], "memory_gb": s["memory"] / 1024, "disk_gb": s["disk"],
                "currency": self.currency,
                "prices": {r: float(s["price_monthly"]) for r in s.get("regions") or []}})
        return {"regions": regions, "sizes": sizes}

    def ensure_key(self, public: str) -> int:
        for k in self.pages("/account/keys", "ssh_keys", 200):
            if _same_key(k.get("public_key") or "", public):
                return k["id"]
        return self.call("POST", "/account/keys", {
            "name": TAG, "public_key": public.strip()})["ssh_key"]["id"]

    def ensure_network(self, name: str, region: str, zone: str) -> dict:
        have = _x(self.pages("/vpcs", "vpcs", 200), name=name)
        # Without a range the service picks one that is free in the account.
        have = have or self.call("POST", "/vpcs", {"name": name, "region": region})["vpc"]
        if have["region"] != region:
            raise CloudError(f"the private network {name} is in another region")
        return {"id": have["id"], "range": have["ip_range"]}

    def ensure_firewall(self, name: str, tag: str, rules: list[dict]) -> str:
        anywhere = {"addresses": ["0.0.0.0/0", "::/0"]}
        body = {"name": name, "tags": [tag], "droplet_ids": [],
                "inbound_rules": [{"protocol": "tcp", "ports": str(r["port"]),
                                   "sources": {"addresses": r["from"]}} for r in rules],
                # Without these, nothing could leave the server.
                "outbound_rules": [{"protocol": p, "ports": "0", "destinations": anywhere}
                                   for p in ("tcp", "udp", "icmp")]}
        have = _x(self.pages("/firewalls", "firewalls", 200), name=name)
        if have:
            self.call("PUT", f"/firewalls/{_id(have['id'])}", body)
            return have["id"]
        # A firewall can only point at a tag that exists.
        self.call("POST", "/tags", {"name": tag})
        return self.call("POST", "/firewalls", body)["firewall"]["id"]

    def create(self, name: str, region: str, size: str, key: int, network: dict,
               firewall: str, tag: str, user_data: str) -> dict:
        got = self.call("POST", "/droplets", {
            "name": name, "region": region, "size": size, "image": self.image,
            "ssh_keys": [key], "vpc_uuid": network["id"], "tags": [tag],
            "user_data": user_data, "ipv6": False, "monitoring": False,
            "with_droplet_agent": False})
        return self._server(got["droplet"], tag)

    def _server(self, d: dict, tag: str) -> dict:
        ips = {n.get("type"): n.get("ip_address")
               for n in (d.get("networks") or {}).get("v4") or []}
        return {"id": str(d["id"]), "name": d["name"], "ready": d.get("status") == "active",
                "public_ip": ips.get("public"), "private_ip": ips.get("private"),
                "region": (d.get("region") or {}).get("slug"), "size": d.get("size_slug"),
                "ours": tag in (d.get("tags") or [])}

    def servers(self, tag: str) -> list[dict]:
        return [self._server(d, tag)
                for d in self.pages("/droplets", "droplets", 200, tag_name=tag)]

    def server(self, sid: str, tag: str) -> dict:
        return self._server(self.call("GET", f"/droplets/{_id(sid)}")["droplet"], tag)

    def delete(self, sid: str) -> None:
        self.call("DELETE", f"/droplets/{_id(sid)}")


class Hetzner(Driver):
    id, label, currency = "hetzner", "Hetzner", "EUR"
    base = "https://api.hetzner.cloud/v1"
    image = "ubuntu-24.04"
    needs = ("Read & Write",)

    def more(self, answer: dict) -> bool:
        return bool(((answer.get("meta") or {}).get("pagination") or {}).get("next_page"))

    def check(self) -> None:
        for path in ("/servers", "/networks", "/firewalls", "/ssh_keys", "/locations",
                     "/server_types"):
            self.call("GET", path, per_page=1)

    def catalog(self) -> dict:
        regions = [{"id": r["name"], "zone": r["network_zone"],
                    "name": ", ".join(x for x in (r.get("city"), r.get("country")) if x)}
                   for r in self.pages("/locations", "locations", 50)]
        pricing = self.call("GET", "/pricing")["pricing"]
        currency = pricing.get("currency") or self.currency
        # The public address is a line of its own on the bill.
        ip = _x(pricing.get("primary_ips") or [], type="ipv4") or {}
        address = {p["location"]: float(p["price_monthly"]["net"])
                   for p in ip.get("prices") or []}
        sizes = []
        for s in self.pages("/server_types", "server_types", 50):
            if s.get("architecture") != "x86":
                continue
            open_in = {x["name"] for x in s.get("locations") or []
                       if x.get("available", True) and not x.get("deprecation")}
            prices = {p["location"]: round(float(p["price_monthly"]["net"])
                                           + address.get(p["location"], 0), 2)
                      for p in s.get("prices") or [] if p["location"] in open_in}
            if prices:
                sizes.append({
                    "id": s["name"], "label": s.get("category") or s["description"],
                    "dedicated": s.get("cpu_type") == "dedicated", "cpus": s["cores"],
                    "memory_gb": float(s["memory"]), "disk_gb": s["disk"],
                    "currency": currency, "prices": prices})
        return {"regions": regions, "sizes": sizes}

    def ensure_key(self, public: str) -> int:
        for k in self.pages("/ssh_keys", "ssh_keys", 50):
            if _same_key(k.get("public_key") or "", public):
                return k["id"]
        return self.call("POST", "/ssh_keys", {
            "name": f"{TAG}-{int(time.time())}", "public_key": public.strip(),
            "labels": {TAG: "key"}})["ssh_key"]["id"]

    def ensure_network(self, name: str, region: str, zone: str) -> dict:
        nets = self.pages("/networks", "networks", 50)
        have = _x(nets, name=name)
        if not have:
            taken = {n["ip_range"].rsplit(".", 2)[0] for n in nets}
            octet = next((o for o in range(90, 250) if f"10.{o}" not in taken), None)
            if octet is None:
                raise CloudError("there is no free address range left for a network")
            cidr = f"10.{octet}.0.0/16"
            have = self.call("POST", "/networks", {
                "name": name, "ip_range": cidr, "labels": {TAG: "network"},
                "subnets": [{"type": "cloud", "ip_range": f"10.{octet}.0.0/20",
                             "network_zone": zone}]})["network"]
        return {"id": str(have["id"]), "range": have["ip_range"]}

    @staticmethod
    def _label(tag: str) -> str:
        return tag.removeprefix(f"{TAG}-")

    def ensure_firewall(self, name: str, tag: str, rules: list[dict]) -> str:
        body = [{"direction": "in", "protocol": "tcp", "port": str(r["port"]),
                 "source_ips": r["from"]} for r in rules]
        have = _x(self.pages("/firewalls", "firewalls", 50), name=name)
        if have:
            self.call("POST", f"/firewalls/{_id(have['id'])}/actions/set_rules",
                      {"rules": body})
            return str(have["id"])
        return str(self.call("POST", "/firewalls", {
            "name": name, "rules": body,
            "labels": {TAG: self._label(tag)}})["firewall"]["id"])

    def create(self, name: str, region: str, size: str, key: int, network: dict,
               firewall: str, tag: str, user_data: str) -> dict:
        # The firewall is part of the request: closed from the first second.
        got = self.call("POST", "/servers", {
            "name": name, "location": region, "server_type": size, "image": self.image,
            "ssh_keys": [key], "networks": [int(network["id"])],
            "firewalls": [{"firewall": int(firewall)}],
            "labels": {TAG: self._label(tag)}, "user_data": user_data,
            "start_after_create": True,
            "public_net": {"enable_ipv4": True, "enable_ipv6": False}})
        return self._server(got["server"], tag)

    def _server(self, d: dict, tag: str) -> dict:
        v4 = (d.get("public_net") or {}).get("ipv4") or {}
        private = d.get("private_net") or []
        return {"id": str(d["id"]), "name": d["name"], "ready": d.get("status") == "running",
                "public_ip": v4.get("ip"), "private_ip": private[0]["ip"] if private else None,
                "region": (d.get("location") or {}).get("name"),
                "size": (d.get("server_type") or {}).get("name"),
                "ours": (d.get("labels") or {}).get(TAG) == self._label(tag)}

    def servers(self, tag: str) -> list[dict]:
        return [self._server(d, tag) for d in self.pages(
            "/servers", "servers", 50, label_selector=f"{TAG}={self._label(tag)}")]

    def server(self, sid: str, tag: str) -> dict:
        return self._server(self.call("GET", f"/servers/{_id(sid)}")["server"], tag)

    def delete(self, sid: str) -> None:
        self.call("DELETE", f"/servers/{_id(sid)}")


def _id(value) -> str:
    """An id that goes into a path."""
    s = str(value)
    if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", s):
        raise CloudError("that is not an id")
    return s


DRIVERS: dict[str, type[Driver]] = {d.id: d for d in (DigitalOcean, Hetzner)}
