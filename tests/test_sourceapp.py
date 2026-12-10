"""RIPEstat's sourceapp: checked against RIPE's allowed characters before any
request, carried by every RIPEstat request when the caller gives one, and sent
as "routemap" by the agent's own lookup of the server's place.

RIPE NCC asked for one sourceapp value per project (ticket answered 11 Dec
2026); stat.ripe.net/docs/data_api allows letters, digits, hyphens and
underscores.
"""
from __future__ import annotations

import asyncio
import io

import httpx
import pytest

from routemap_engine import agent, geo, httpclient, ripe, whereami

GOOD = ["routemap", "falconeye", "routemap-desktop", "my_ripestat_id", "as3333RIPEstat"]
BAD = ["route map", "routemap/1", "a&b=c", "routemap\n", "réseau", "x;y", "a.b", "#", " "]


@pytest.mark.parametrize("value", GOOD)
def test_ripes_allowed_values_pass(value):
    assert ripe.check_sourceapp(value) == value


@pytest.mark.parametrize("value", [None, ""])
def test_no_value_means_no_sourceapp(value):
    assert ripe.check_sourceapp(value) is None


@pytest.mark.parametrize("value", BAD)
def test_anything_else_is_refused_before_a_request(value, monkeypatch):
    sent = []
    _mock(monkeypatch, sent)
    with pytest.raises(ValueError):
        ripe.check_sourceapp(value)
    with pytest.raises(ValueError):
        ripe.RipeStat(user_agent="t", sourceapp=value)
    with pytest.raises(ValueError):
        asyncio.run(geo.ip_geolocate(["62.115.1.2"], sourceapp=value))
    with pytest.raises(ValueError):
        asyncio.run(whereami.public_ip(sourceapp=value))
    with pytest.raises(ValueError):
        asyncio.run(whereami.asn_of("62.115.1.2", sourceapp=value))
    with pytest.raises(ValueError):
        asyncio.run(whereami.locate_me(sourceapp=value))
    assert sent == []


def _answer(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    if "whats-my-ip" in path:
        return httpx.Response(200, json={"data": {"ip": "203.0.113.77"}})
    if "maxmind-geo-lite" in path:
        return httpx.Response(200, json={"data": {"located_resources": [{"locations": [
            {"latitude": 50.11, "longitude": 8.68, "city": "Frankfurt am Main", "country": "DE"}]}]}})
    if "network-info" in path:
        return httpx.Response(200, json={"data": {"asns": ["3320"], "prefix": "203.0.113.0/24"}})
    return httpx.Response(200, json={"data": {}})


def _mock(monkeypatch, sent: list) -> None:
    """Every engine HTTP client answers from _answer and records the request."""
    real = httpclient.client

    def handler(request):
        sent.append(request)
        return _answer(request)

    def client(**kw):
        kw["transport"] = httpx.MockTransport(handler)
        return real(**kw)
    monkeypatch.setattr(httpclient, "client", client)


def _all_carry(sent, value):
    ripestat = [r for r in sent if r.url.host == "stat.ripe.net"]
    assert ripestat, "no RIPEstat request was made"
    assert [r.url.params.get("sourceapp") for r in ripestat] == [value] * len(ripestat), \
        [str(r.url) for r in ripestat]


@pytest.mark.parametrize("value", [None, "falconeye"])
def test_every_ripestat_call_carries_the_callers_sourceapp_and_only_that(value, monkeypatch):
    sent = []
    _mock(monkeypatch, sent)
    asyncio.run(geo.ip_geolocate(["62.115.1.2"], sourceapp=value))
    asyncio.run(whereami.public_ip(sourceapp=value))
    asyncio.run(whereami.asn_of("62.115.1.2", sourceapp=value))
    asyncio.run(whereami.locate_me(sourceapp=value))
    stat = ripe.RipeStat(user_agent="t", sourceapp=value, transport=httpx.MockTransport(
        lambda r: (sent.append(r), _answer(r))[1]))
    asyncio.run(stat.call("network-info", resource="62.115.1.2"))
    _all_carry(sent, value)


def test_the_agents_place_lookup_says_it_is_routemap(monkeypatch):
    """The server looks itself up at RIPEstat for "From the agent's public IP";
    those requests carry sourceapp=routemap like the app's own."""
    sent = []
    _mock(monkeypatch, sent)
    out = io.StringIO()
    agent.serve(["1", "hello", "--place", "ip"], out=out)
    run = agent.read_run(io.BytesIO(out.getvalue().encode()))
    assert run.origin and run.origin["cc"] == "DE"
    _all_carry(sent, "routemap")
    assert agent.SOURCEAPP == ripe.check_sourceapp(agent.SOURCEAPP)
