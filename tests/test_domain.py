"""routemap_engine.domain: the addresses a domain uses for web, mail and DNS.

Every lookup is faked: system lookups through a getaddrinfo table, MX and NS
through a query table. One test asks a DNS stub on 127.0.0.1 through dnspython,
so the real query path runs too. Nothing leaves the machine.
"""
import ipaddress
import socket
import threading

import pytest

from routemap_engine import domain

A, AAAA = socket.AF_INET, socket.AF_INET6


def _gai(table, calls=None):
    """getaddrinfo over {host: [addresses]}; a missing host is EAI_NONAME."""
    def getaddrinfo(host, port, family, socktype):
        if calls is not None:
            calls.append((host, family))
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "not known")
        if isinstance(table[host], Exception):
            raise table[host]
        addrs = [a for a in table[host] if (":" in a) == (family == AAAA)]
        return [(family, socktype, 6, "", (a, 0) if family == A else (a, 0, 0, 0)) for a in addrs]
    return getaddrinfo


def _query(table, server="192.0.2.53", errors=None):
    """MX and NS answers from {(name, rtype): [(pref, host)]}."""
    def query(name, rtype, servers, timeout, deadline, clock):
        if errors and (name, rtype) in errors:
            return [], None, errors[(name, rtype)]
        return list(table.get((name, rtype), [])), server, None
    return query


SITE = {
    "example.org": ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
    "mx1.example.org": ["93.184.215.25"],
    "mx2.example.org": ["93.184.215.26", "2606:2800:21f::25"],
    "a.iana-servers.net": ["199.43.135.53", "2001:500:8f::53"],
    "b.iana-servers.net": ["199.43.133.53"],
}
RECORDS = {
    ("example.org", "MX"): [(20, "mx2.example.org"), (10, "mx1.example.org")],
    ("example.org", "NS"): [(None, "b.iana-servers.net"), (None, "a.iana-servers.net")],
}


def _plan(table=SITE, records=RECORDS, **kw):
    return domain.resolve_domain("example.org", getaddrinfo=_gai(table), servers=["192.0.2.53"],
                                 query=_query(records), **kw)


def test_the_names_own_addresses_come_first_then_mail_by_preference_then_dns_by_name():
    plan = _plan()
    order = [(a.address, a.roles) for a in plan.addresses]
    assert order == [
        ("93.184.215.14", ["web"]), ("2606:2800:21f:cb07:6820:80da:af6b:8b2c", ["web"]),
        ("93.184.215.25", ["mail"]),                                    # MX 10 before MX 20
        ("93.184.215.26", ["mail"]), ("2606:2800:21f::25", ["mail"]),
        ("199.43.135.53", ["dns"]), ("2001:500:8f::53", ["dns"]),         # a.iana before b.iana
        ("199.43.133.53", ["dns"]),
    ]
    assert plan.addresses[2].mx_preference == 10 and plan.addresses[3].mx_preference == 20
    assert plan.not_traced == []
    assert plan.resolvers == {"A": domain.SYSTEM, "AAAA": domain.SYSTEM, "MX": "192.0.2.53", "NS": "192.0.2.53"}


def test_at_most_eight_and_every_other_address_is_listed_with_its_reason():
    table = dict(SITE, **{"c.iana-servers.net": ["199.43.134.53", "2001:500:8c::53"]})
    records = {**RECORDS, ("example.org", "NS"): RECORDS[("example.org", "NS")] + [(None, "c.iana-servers.net")]}
    plan = _plan(table, records)
    assert len(plan.addresses) == domain.MAX_ADDRESSES
    left = [(n.address, n.reason, n.roles) for n in plan.not_traced]
    assert left == [("199.43.134.53", "limit", ["dns"]), ("2001:500:8c::53", "limit", ["dns"])]
    assert domain.reason_text(plan.not_traced[0]) == "limit of 8 addresses reached"
    assert len(_plan(max_addresses=3).addresses) == 3


def test_one_address_with_two_roles_is_traced_once_and_keeps_both():
    table = dict(SITE, **{"ns.example.org": ["93.184.215.25"]})
    records = {**RECORDS, ("example.org", "NS"): [(None, "ns.example.org")]}
    plan = _plan(table, records)
    shared = [a for a in plan.addresses if a.address == "93.184.215.25"]
    assert len(shared) == 1
    assert shared[0].roles == ["mail", "dns"] and shared[0].hostnames == ["mx1.example.org", "ns.example.org"]


@pytest.mark.parametrize("family,kept,other", [("4", 4, 6), ("6", 6, 4)])
def test_the_ip_version_setting_applies_and_the_other_family_is_listed(family, kept, other):
    plan = _plan(family=family)
    assert plan.addresses and {a.family for a in plan.addresses} == {kept}
    skipped = [n for n in plan.not_traced if n.reason == "family"]
    assert skipped and all((":" in n.address) == (other == 6) for n in skipped)
    text = domain.reason_text(skipped[0], family=family)
    assert text.startswith("IPv6 address" if other == 6 else "IPv4 address") and "only" in text


@pytest.mark.parametrize("addr", ["10.0.0.25", "100.64.1.1", "192.168.1.53", "127.0.0.1", "fd00::25",
                                  "::ffff:192.168.1.1", "198.18.0.1"])
def test_a_private_or_reserved_address_is_never_traced(addr):
    table = dict(SITE, **{"mx1.example.org": [addr]})
    plan = _plan(table)
    same = lambda x: ipaddress.ip_address(x) == ipaddress.ip_address(addr)  # noqa: E731 - 3.13 prints mapped forms dotted
    assert not any(same(a.address) for a in plan.addresses)
    assert any(n.address and same(n.address) and n.reason == "private" for n in plan.not_traced)


def test_a_null_mx_is_noted_not_traced():
    plan = _plan(records={**RECORDS, ("example.org", "MX"): [(0, "")]})
    assert any(n.reason == "null_mx" for n in plan.not_traced)
    assert not any("mail" in a.roles for a in plan.addresses)


def test_a_host_without_addresses_and_a_failed_lookup_are_listed():
    table = dict(SITE, **{"mx1.example.org": socket.gaierror(socket.EAI_AGAIN, "temporary")})
    del table["mx2.example.org"]
    plan = _plan(table)
    reasons = {tuple(n.hostnames): n for n in plan.not_traced}
    assert reasons[("mx1.example.org",)].reason == "lookup_failed"
    assert domain.reason_text(reasons[("mx1.example.org",)]) == "lookup failed (gaierror)"
    assert reasons[("mx2.example.org",)].reason == "no_address"


def test_a_failed_mx_or_ns_query_never_fails_the_step():
    plan = domain.resolve_domain("example.org", getaddrinfo=_gai(SITE), servers=["192.0.2.53"],
                                 query=_query(RECORDS, errors={("example.org", "MX"): "no answer in 2 s",
                                                               ("example.org", "NS"): "no answer in 2 s"}))
    assert [a.roles for a in plan.addresses] == [["web"], ["web"]]
    assert plan.errors == ["MX: no answer in 2 s", "NS: no answer in 2 s"]
    assert "MX" not in plan.resolvers and "NS" not in plan.resolvers


def test_a_spent_budget_stops_lookups_and_lists_the_rest():
    ticks = iter([0.0, 0.0, 0.0, 0.0] + [100.0] * 50)
    plan = _plan(clock=lambda: next(ticks), budget=8.0)
    assert any(n.reason == "budget" for n in plan.not_traced)
    assert len(plan.addresses) < 8


def test_an_address_is_not_a_domain():
    with pytest.raises(domain.NotADomain):
        domain.resolve_domain("93.184.215.14", getaddrinfo=_gai(SITE), servers=[], query=_query({}))
    with pytest.raises(ValueError):
        domain.resolve_domain("not a name!", getaddrinfo=_gai(SITE), servers=[], query=_query({}))


def test_the_plan_round_trips_as_plain_data():
    d = _plan().to_dict()
    assert set(d) == {"name", "family", "addresses", "not_traced", "resolvers", "errors"}
    assert d["addresses"][0] == {"address": "93.184.215.14", "family": 4, "roles": ["web"],
                                 "hostnames": ["example.org"], "mx_preference": None}


def test_no_readable_dns_servers_means_no_mx_or_ns_and_says_so():
    plan = domain.resolve_domain("example.org", getaddrinfo=_gai(SITE), servers=[])
    assert [a.roles for a in plan.addresses] == [["web"], ["web"]]
    assert plan.errors == ["MX: this computer's DNS servers could not be read",
                           "NS: this computer's DNS servers could not be read"]


def test_the_real_query_path_against_a_local_stub():
    """MX and NS through dnspython to a DNS stub on 127.0.0.1 (no network)."""
    import dns.message
    import dns.rrset
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(4096)
            except OSError:
                continue
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            qname, rtype = q.question[0].name, q.question[0].rdtype
            if dns.rdatatype.to_text(rtype) == "MX":
                r.answer.append(dns.rrset.from_text(qname, 300, "IN", "MX", "10 mx1.example.org."))
            elif dns.rdatatype.to_text(rtype) == "NS":
                r.answer.append(dns.rrset.from_text(qname, 300, "IN", "NS", "a.iana-servers.net."))
            sock.sendto(r.to_wire(), peer)
    import dns.rdatatype
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        import dns.query
        real_udp, real_tcp = dns.query.udp, dns.query.tcp

        def udp(q, where, timeout=None, port=53, **kw):
            return real_udp(q, where, timeout=timeout, port=sock.getsockname()[1], **kw)
        dns.query.udp = udp
        try:
            plan = domain.resolve_domain("example.org", getaddrinfo=_gai(SITE), servers=["127.0.0.1"])
        finally:
            dns.query.udp, dns.query.tcp = real_udp, real_tcp
    finally:
        stop.set()
        t.join(2)
        sock.close()
    assert port
    assert [a.address for a in plan.addresses] == ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
                                                   "93.184.215.25", "199.43.135.53", "2001:500:8f::53"]
    assert plan.resolvers["MX"] == "127.0.0.1" and plan.resolvers["NS"] == "127.0.0.1"
