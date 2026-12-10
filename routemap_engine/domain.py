"""
The addresses a domain uses, for tracing them together (0.10.0).

WHAT IS RESOLVED
----------------
* **The name's own addresses** (role ``web``): one ``getaddrinfo`` for IPv4
  (A) and one for IPv6 (AAAA) through the system resolver, the resolver every
  trace already uses.
* **Its mail servers** (role ``mail``): the MX records, asked of the DNS
  servers this computer is configured with, then each mail host's A and AAAA
  through the system resolver. A null MX (RFC 7505: preference 0 and the root
  as the host, "this domain accepts no mail") is noted, not traced.
* **Its name servers** (role ``dns``): the NS records, asked the same way,
  then each name server's A and AAAA.

Only this computer's own DNS servers are asked (the ones its operating system
is set to use, read by dnspython: /etc/resolv.conf on Linux and macOS, the
registry on Windows); no other resolver is. The server that answered the MX
and NS queries is recorded, so a report can name it. Plain DNS is not
encrypted.

WHICH ADDRESSES ARE TRACED
--------------------------
Addresses are merged: one address keeps every role and host name it was found
under. In priority order (the name's own addresses, then mail hosts by MX
preference, then name servers by name), the first :data:`MAX_ADDRESSES` of the
family asked for are traced. Every other address, and every host that gave no
address, is listed with its reason (:data:`REASONS`). A private, CGNAT or
reserved address (``netaddr.is_private_ip``) is never traced or looked up.

BUDGET
------
Every DNS query has :data:`QUERY_TIMEOUT` and the whole step :data:`BUDGET`;
a lookup the budget no longer covers is not made, and its host is listed as
``budget``. A failed lookup contributes nothing and never fails the step. Names
and addresses are logged only through ``logsafe.tag``.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Callable

from routemap_engine.logsafe import tag
from routemap_engine.netaddr import is_private_ip
from routemap_engine.target import validate_target

log = logging.getLogger("routemap_engine.domain")

ROLE_WEB, ROLE_MAIL, ROLE_DNS = "web", "mail", "dns"
ROLES = (ROLE_WEB, ROLE_MAIL, ROLE_DNS)
MAX_ADDRESSES = 8
QUERY_TIMEOUT = 2.0          # seconds per DNS query
BUDGET = 8.0                 # seconds for the whole step
MAX_HOSTS = 16               # MX and NS hosts looked up at most, each kind
SYSTEM = "system resolver"

REASONS = {
    "limit": "limit of {n} addresses reached",
    "family": "{family} address; the trace is set to {setting} only",
    "private": "private or reserved address, not traced or looked up",
    "no_address": "no address records",
    "lookup_failed": "lookup failed",
    "budget": "not looked up: the time for the lookup was spent",
    "null_mx": "null MX: the domain accepts no mail (RFC 7505)",
}

_FAMILY = {"A": socket.AF_INET, "AAAA": socket.AF_INET6}


@dataclass
class DomainAddress:
    """One address to trace, with every role and host name it was found under."""
    address: str
    family: int
    roles: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    mx_preference: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NotTraced:
    """A host or address found but not traced, and why."""
    reason: str
    roles: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    address: str | None = None
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class DomainPlan:
    name: str
    family: str
    addresses: list[DomainAddress] = field(default_factory=list)
    not_traced: list[NotTraced] = field(default_factory=list)
    resolvers: dict = field(default_factory=dict)     # {"A": ..., "MX": server, "NS": server}
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "family": self.family,
                "addresses": [a.to_dict() for a in self.addresses],
                "not_traced": [n.to_dict() for n in self.not_traced],
                "resolvers": dict(self.resolvers), "errors": list(self.errors)}


class NotADomain(ValueError):
    """The input is an address, not a name: there is no domain to resolve."""


def system_servers() -> list[str]:
    """The DNS servers this computer is configured with, as dnspython reads
    them; empty when they cannot be read."""
    try:
        import dns.resolver
        return [str(s) for s in dns.resolver.Resolver(configure=True).nameservers]
    except Exception:  # noqa: BLE001 - no configuration means no MX or NS lookup
        return []


def _query_records(name: str, rtype: str, servers: list[str], timeout: float, deadline: float,
                   clock) -> tuple[list[tuple], str | None, str | None]:
    """(records, server that answered, error) for an MX or NS query of *name*.
    MX records are (preference, host); NS records are (None, host)."""
    import dns.exception
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    if not servers:
        return [], None, "this computer's DNS servers could not be read"
    wanted = dns.rdatatype.from_text(rtype)
    error = None
    for server in servers:
        left = deadline - clock()
        if left <= 0.05:
            return [], None, "budget"
        query = dns.message.make_query(name, rtype)
        try:
            response = dns.query.udp(query, server, timeout=min(timeout, left))
            if response.flags & dns.flags.TC:
                left = deadline - clock()
                if left <= 0.05:
                    return [], None, "budget"
                response = dns.query.tcp(query, server, timeout=min(timeout, left))
        except dns.exception.Timeout:
            error = f"no answer in {timeout:g} s"
            continue
        except (OSError, dns.exception.DNSException) as exc:
            error = f"query failed ({exc.__class__.__name__})"
            continue
        rcode = response.rcode()
        if rcode == dns.rcode.NXDOMAIN:
            return [], server, "the name does not exist"
        if rcode != dns.rcode.NOERROR:
            error = f"answer {dns.rcode.to_text(rcode)}"
            continue
        out = []
        for rrset in response.answer:
            if rrset.rdtype != wanted:
                continue
            for r in rrset:
                if rtype == "MX":
                    out.append((int(r.preference), r.exchange.to_text(omit_final_dot=True)))
                else:
                    out.append((None, r.target.to_text(omit_final_dot=True)))
        return out, server, None
    return [], None, error or "no answer"


def _addresses_of(host: str, getaddrinfo) -> tuple[list[tuple[str, int]], str | None]:
    """[(address, family)] of *host* through the system resolver, A first."""
    out: list[tuple[str, int]] = []
    error = None
    for rtype in ("A", "AAAA"):
        try:
            infos = getaddrinfo(host, None, _FAMILY[rtype], socket.SOCK_STREAM)
        except socket.gaierror as exc:
            if exc.errno not in (getattr(socket, "EAI_NONAME", -2), getattr(socket, "EAI_NODATA", -5)):
                error = exc.__class__.__name__
            continue
        except (UnicodeError, OSError) as exc:
            error = exc.__class__.__name__
            continue
        for fam, _t, _p, _c, sockaddr in infos:
            if fam != _FAMILY[rtype]:
                continue
            addr = str(ipaddress.ip_address(sockaddr[0].split("%")[0]))
            if all(addr != a for a, _f in out):
                out.append((addr, 4 if rtype == "A" else 6))
    return out, error


def resolve_domain(name: str, family: str = "auto", *, max_addresses: int = MAX_ADDRESSES,
                   budget: float = BUDGET, query_timeout: float = QUERY_TIMEOUT,
                   getaddrinfo=socket.getaddrinfo, servers: list[str] | None = None,
                   query: Callable | None = None,
                   clock: Callable[[], float] = time.monotonic) -> DomainPlan:
    """The addresses *name* uses for web, mail and DNS, merged, in priority
    order, at most *max_addresses* of *family* ("auto", "4" or "6") to trace,
    and every other one with its reason. *servers* are the DNS servers for MX
    and NS (default: this computer's own); *query* replaces the MX and NS query
    in tests: ``query(name, rtype, servers, timeout, deadline, clock)``."""
    host = validate_target(name)
    try:
        ipaddress.ip_address(host)
        raise NotADomain(f"{host} is an address, not a domain name")
    except ValueError as exc:
        if isinstance(exc, NotADomain):
            raise
    if family not in ("auto", "4", "6"):
        raise ValueError(f"family must be auto, 4 or 6, not {family!r}")
    max_addresses = max(1, int(max_addresses))
    started = clock()
    deadline = started + budget
    servers = system_servers() if servers is None else list(servers)
    query = query or _query_records
    plan = DomainPlan(name=host, family=family, resolvers={"A": SYSTEM, "AAAA": SYSTEM})

    # Every host in priority order: (host, role, MX preference).
    hosts: list[tuple[str, str, int | None]] = [(host, ROLE_WEB, None)]
    for rtype, role in (("MX", ROLE_MAIL), ("NS", ROLE_DNS)):
        records, server, error = query(host, rtype, servers, query_timeout, deadline, clock)
        if server:
            plan.resolvers[rtype] = server
        if error:
            plan.errors.append(f"{rtype}: {error}")
            log.info("event=domain_query_failed name=%s rtype=%s", tag(host), rtype)
        ordered = sorted(records, key=lambda r: (r[0] if r[0] is not None else 0, r[1].lower()))
        for pref, target in ordered[:MAX_HOSTS]:
            if rtype == "MX" and target in ("", "."):
                plan.not_traced.append(NotTraced("null_mx", [role], [host]))
                continue
            hosts.append((target.lower(), role, pref))

    found: dict[str, DomainAddress] = {}
    order: list[str] = []
    for target, role, pref in hosts:
        if clock() >= deadline:
            plan.not_traced.append(NotTraced("budget", [role], [target]))
            continue
        addrs, error = _addresses_of(target, getaddrinfo)
        if not addrs:
            plan.not_traced.append(NotTraced("lookup_failed" if error else "no_address", [role], [target],
                                             detail=error or ""))
            continue
        for addr, fam in addrs:
            entry = found.get(addr)
            if entry is None:
                entry = found[addr] = DomainAddress(addr, fam)
                order.append(addr)
            if role not in entry.roles:
                entry.roles.append(role)
            if target not in entry.hostnames:
                entry.hostnames.append(target)
            if pref is not None and (entry.mx_preference is None or pref < entry.mx_preference):
                entry.mx_preference = pref

    for addr in order:
        entry = found[addr]
        if is_private_ip(addr):
            plan.not_traced.append(NotTraced("private", entry.roles, entry.hostnames, addr))
        elif family != "auto" and str(entry.family) != family:
            plan.not_traced.append(NotTraced("family", entry.roles, entry.hostnames, addr))
        elif len(plan.addresses) >= max_addresses:
            plan.not_traced.append(NotTraced("limit", entry.roles, entry.hostnames, addr))
        else:
            plan.addresses.append(entry)
    log.info("event=domain_resolved name=%s addresses=%d not_traced=%d seconds=%.2f",
             tag(host), len(plan.addresses), len(plan.not_traced), clock() - started)
    return plan


def reason_text(item: NotTraced | dict, *, max_addresses: int = MAX_ADDRESSES, family: str = "auto") -> str:
    """The sentence a window or report shows for a not-traced entry."""
    d = item.to_dict() if isinstance(item, NotTraced) else dict(item)
    template = REASONS.get(d.get("reason"), d.get("reason") or "")
    addr = d.get("address") or ""
    fam = "IPv6" if ":" in addr else "IPv4"
    setting = {"4": "IPv4", "6": "IPv6"}.get(family, "one family")
    text = template.format(n=max_addresses, family=fam, setting=setting)
    if d.get("detail") and d.get("reason") == "lookup_failed":
        text += f" ({d['detail']})"
    return text
