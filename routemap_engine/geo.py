"""
Per-hop geolocation, the RTT physics bound, and the hop annotations.

THE PROBLEM THIS SOLVES
-----------------------
Drawing a traceroute on a map by feeding each hop to an IP geolocation
database produces a path that crosses oceans it did not cross. The reason is
not that the databases are bad; it is that a backbone router's address is
registered wherever its operator filed the prefix. A Tata router in the middle
of a Manila-to-California path geolocates to whatever country Tata registered
that block in, and the map then shows the packet detouring through it.

Two defences, in this order:

1. Ask the router's hostname first (``routemap_engine/hoiho.py``, then the
   carrier site-code table in ``routemap_engine/sitecodes.py``). The carrier's
   own naming scheme is better evidence than a registry entry.
2. Check every candidate location against the speed of light. A location that
   cannot be reached and returned from inside the measured RTT is wrong, no
   matter which source said it, so it is rejected and the next source is tried.

THE BOUND
---------
Light in fibre travels about 200 km per millisecond (c times a refractive index
of roughly 1.47, so about 204 km/ms; 200 is the round number everybody uses).
An RTT is a round trip, so the distance a hop can be away is at most

    max_km = min_rtt_ms * 200 / 2 = min_rtt_ms * 100

:data:`KM_PER_MS_ROUND_TRIP` is that 100.

Three properties of this bound matter, and getting any of them wrong turns a
sanity check into a source of false rejections:

* It is an **upper** limit only. Real paths are longer than the great circle,
  routers add processing delay, and queueing and asymmetric return paths inflate
  RTTs routinely. A hop whose RTT is far larger than the distance needs is
  normal and is never rejected for it. Only the impossible direction is checked.
* It is measured against the **minimum** RTT of the hop's probes, because the
  floor of several samples is the closest thing to propagation delay. Using the
  average would reject real locations on a congested path.
* It is applied with a tolerance (:data:`SLACK_KM`), because the origin itself
  is only known to city level and the first hop of a trace legitimately reports
  0.0 ms. Without it, a 0.2 ms LAN hop would "prove" that every location on
  earth is impossible.

ANNOTATIONS
-----------
The three things an investigator reading a trace has to know not to
misinterpret, each stated rather than left as a surprising number:

* An RTT that falls at the *next* hop means the inflated hop's reply took a
  different way back, not that the packet went somewhere and came back. Labelled
  as an asymmetric return path, and the hop is not moved on the map.
* Loss at a middle hop with less loss at the best later hop is the router
  rate-limiting its own ICMP replies, not packets being dropped. It is the
  single most common misreading of a traceroute. Only loss that persists to the
  destination is reported as loss for the route (:func:`loss_verdict`).
* A tail of hops that never answer is the destination or its firewall declining
  ICMP, which is not a broken path.

SOURCES ARE PASSED IN
---------------------
The three network sources (PTR, Hoiho, the IP database) arrive as a
:class:`Sources` value, so the engine holds no configuration of its own. The
desktop app builds one from its settings with :func:`default_sources`;
FalconEye builds one from its server config and its own database-backed cache.
The carrier site-code table is offline and always consulted.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import math

from dataclasses import dataclass
from typing import Awaitable, Callable

import dns.resolver
import dns.reversename
import httpx

from routemap_engine import clean, hoiho, httpclient, sitecodes
from routemap_engine.cache import Cache
from routemap_engine.logsafe import tag
from routemap_engine.netaddr import is_private_ip
from routemap_engine.parse import Hop, is_routable_hostname
from routemap_engine.ripe import check_sourceapp

log = logging.getLogger("routemap_engine.geo")

DEFAULT_USER_AGENT = hoiho.DEFAULT_USER_AGENT
DEFAULT_HTTP_TIMEOUT = 10.0

# Half of ~200 km/ms in fibre, because an RTT is a round trip. See the module
# docstring for the derivation and for why it is an upper bound only.
KM_PER_MS_ROUND_TRIP = 100.0
# Tolerance on the bound: the origin is a city, not a point, and a sub-millisecond
# first hop is a real measurement that must not be allowed to rule out the world.
SLACK_KM = 300.0

# Source labels. These are the contract with every renderer: the FalconEye tab,
# its MCP tool, the desktop table and the JSON export.
SOURCE_HOIHO = "hoiho"
SOURCE_SITE_CODE = sitecodes.SOURCE   # "site-code"
SOURCE_IP_DB = "ip-db"
SOURCE_LOCAL = "local"
SOURCE_UNRESOLVED = "unresolved"
# The destination answered faster than the place it is registered at allows:
# it is served from somewhere near the origin (anycast), placed at the largest
# city the RTT reaches. An inference, said as one ("likely anycast").
SOURCE_ANYCAST = "anycast"
# A hop no source placed, between two placed hops in one city: put in that
# city, and said to be inferred (drawn hollow). An inference from the path,
# not a source's answer about the router.
SOURCE_NEIGHBOURS = "neighbours"
NEIGHBOURS_SAME_CITY_KM = 50.0

# Set on a hop placed only to country level (the IP database had no city).
# Absent on every other hop.
PRECISION_COUNTRY = "country"

RIPESTAT_GEO = "https://stat.ripe.net/data/maxmind-geo-lite/data.json"
# Bounded fan-out: a 30-hop trace must not open 30 sockets to RIPEstat at once.
IP_DB_CONCURRENCY = 6

# Annotation thresholds. A hop has to be inflated by BOTH an absolute margin and
# a ratio before it is called out, so a 2 ms wobble on a 1 ms LAN hop and a
# 5 ms wobble on a 200 ms transpacific hop are both left alone.
INFLATION_ABS_MS = 25.0
INFLATION_FACTOR = 1.4

# Hard ceilings on each external source, independent of that source's own
# per-request timeout. A client timeout bounds one call; these bound the source.
# Hoiho batches a whole trace into one request, the IP database makes one
# request per address at concurrency 6, and PTR is 40 lookups at concurrency 8,
# so each gets the time its shape needs and no more.
#
# A source that runs out of time contributes nothing and the hops it would have
# placed are reported unresolved. It never fails the trace: the whole point of
# having three sources is that losing one is survivable.
HOIHO_BUDGET_SECONDS = 15.0
IP_DB_BUDGET_SECONDS = 20.0
REVERSE_DNS_BUDGET_SECONDS = 12.0

ANNOT_LOCAL = "local / ISP internal"
ANNOT_RTT_IMPOSSIBLE = "location impossible for RTT"
ANNOT_ASYMMETRIC = "likely asymmetric return path"
ANNOT_ICMP_LIMIT = "ICMP rate limiting, not real loss"
ANNOT_NO_ICMP = "destination or path does not answer ICMP"


# ------------------------------------------------------------------ geometry ---

def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometres.

    The great circle is the *shortest* path between two points, so using it for
    an upper bound is the conservative direction: a real fibre route is longer,
    which can only make a location harder to reach, never easier. A bound built
    on the shortest possible path therefore never rejects a location the light
    could have reached.
    """
    radius_km = 6371.0088
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = phi2 - phi1
    d_lambda = math.radians(lon2 - lon1)
    a = (math.sin(d_phi / 2) ** 2
         + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2)
    return 2 * radius_km * math.asin(min(1.0, math.sqrt(a)))


# Coordinates a geolocation database returns when it means "no idea".
#
# 0,0 is the big one: RIPEstat/MaxMind answered 0.0,0.0 for three of the
# Arelion hops in the v3.35.0 fixtures. That point is in the Gulf of Guinea,
# and treating it as a location would put routers in the ocean off Ghana, which
# is precisely the class of confident-but-wrong placement this tab exists to
# stop. The others are the centroids some databases return for a country or for
# the planet when they can only narrow it that far; they are real places, but
# as an answer about a specific router they mean "unknown".
_SENTINEL_COORDS = {
    (0.0, 0.0),        # null island: "no data" from almost every geolocation DB
    (38.0, -97.0),     # MaxMind's historical centre-of-the-US fallback
    (37.751, -97.822), # its later, more precise centre-of-the-US fallback
}
# How close counts as "that sentinel". Tight: a real router can legitimately be
# a few kilometres from any of these, and only the exact fallback value is the
# one that means nothing.
_SENTINEL_TOLERANCE = 0.01


def is_sentinel(lat: float, lon: float) -> bool:
    """Whether (lat, lon) is a database's way of saying it does not know."""
    return any(abs(lat - s_lat) <= _SENTINEL_TOLERANCE
               and abs(lon - s_lon) <= _SENTINEL_TOLERANCE
               for s_lat, s_lon in _SENTINEL_COORDS)


def max_distance_km(min_rtt_ms: float, slack_km: float = SLACK_KM) -> float:
    """The furthest a hop answering in *min_rtt_ms* can be from the origin,
    *slack_km* being how far the origin itself may be from where it is said
    to be (SLACK_KM for a city from a public IP; less for a RIPE Atlas probe,
    see atlas.PROBE_SLACK_KM)."""
    return max(0.0, float(min_rtt_ms)) * KM_PER_MS_ROUND_TRIP + slack_km


def rtt_allows(origin: tuple[float, float] | None, lat: float, lon: float,
               min_rtt_ms: float | None, slack_km: float = SLACK_KM) -> tuple[bool, float | None, float | None]:
    """Whether a location is reachable inside the measured RTT.

    Returns ``(allowed, distance_km, budget_km)``. Unknowable cases allow:
    with no origin or no RTT sample there is nothing to contradict, and
    inventing a rejection from missing data would be worse than drawing the
    hop. The caller renders ``distance_km`` either way, so an operator can see
    the margin on a hop that passed.
    """
    if origin is None or min_rtt_ms is None:
        return True, None, None
    distance = haversine_km(origin[0], origin[1], lat, lon)
    budget = max_distance_km(min_rtt_ms, slack_km)
    return distance <= budget, round(distance, 1), round(budget, 1)


# --------------------------------------------------------------- classifying ---

def classify_address(addr: str) -> str:
    """"local" for an address that is not routable on the public internet.

    Delegates to ``netaddr.is_private_ip``, which is the engine's one answer
    to this question and already covers the ranges the stdlib flags miss: CGNAT (100.64.0.0/10), 0.0.0.0/8 and the NAT64 prefix. CGNAT matters
    here specifically, because a carrier-NAT hop is the second or third hop of
    most consumer traces and geolocating it would place the operator's own ISP
    wherever the carrier registered that block.
    """
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        return SOURCE_UNRESOLVED
    return SOURCE_LOCAL if is_private_ip(addr) else "public"


# ------------------------------------------------------------- the IP source ---

async def _ip_geolocate_one(client: httpx.AsyncClient, semaphore: asyncio.Semaphore,
                            addr: str, user_agent: str, timeout: float,
                            sourceapp: str | None = None) -> dict | None:
    """One address through RIPEstat's MaxMind GeoLite view.

    RIPEstat is free and keyless, and it is the upstream FalconEye's IP
    Reputation tab already declares, so the engine adds no new third party.
    Never raises.
    """
    async with semaphore:
        try:
            response = await client.get(
                RIPESTAT_GEO, params=_ripestat_params(addr, sourceapp), timeout=timeout,
                headers={"User-Agent": user_agent})
        except Exception as exc:
            log.warning("ip geolocation exception for %s: %s", tag(addr), exc)
            return None
    if response.status_code != 200:
        return None
    try:
        body = response.json()
    except Exception:
        return None
    located = ((body.get("data") or {}).get("located_resources") or [])
    if not located:
        return None
    locations = located[0].get("locations") or []
    if not locations:
        return None
    first = locations[0]
    try:
        lat = float(first["latitude"])
        lon = float(first["longitude"])
    except (KeyError, TypeError, ValueError):
        return None
    if math.isnan(lat) or math.isnan(lon):
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    if is_sentinel(lat, lon):
        # Not an answer. Returning None here is what lets the hop fall through
        # to being reported as unplaced rather than drawn in the Gulf of Guinea.
        log.info("event=ip_geo_sentinel addr=%s lat=%s lon=%s", tag(addr), lat, lon)
        return None
    return {"lat": lat, "lon": lon,
            "city": clean.text(first.get("city")),
            "cc": clean.country(first.get("country"))}


def _ripestat_params(resource: str, sourceapp: str | None) -> dict:
    """RIPEstat asks regular users to identify themselves with ``sourceapp``."""
    params = {"resource": resource}
    if check_sourceapp(sourceapp):
        params["sourceapp"] = sourceapp
    return params


async def ip_geolocate(addresses: list[str], *, user_agent: str = DEFAULT_USER_AGENT,
                       timeout: float = DEFAULT_HTTP_TIMEOUT,
                       sourceapp: str | None = None) -> dict:
    """Geolocate several public addresses at once. Never raises for a lookup;
    a *sourceapp* RIPEstat would not accept raises ValueError first."""
    check_sourceapp(sourceapp)
    wanted = [a for a in dict.fromkeys(addresses) if a]
    if not wanted:
        return {}
    semaphore = asyncio.Semaphore(IP_DB_CONCURRENCY)
    async with httpclient.client() as client:
        results = await asyncio.gather(
            *[_ip_geolocate_one(client, semaphore, addr, user_agent, timeout, sourceapp)
              for addr in wanted],
            return_exceptions=True)
    out = {}
    for addr, result in zip(wanted, results):
        if isinstance(result, dict):
            out[addr] = result
    return out


# ------------------------------------------------------------ reverse DNS ---
#
# WHY THIS EXISTS, AND WHY IT IS NOT OPTIONAL
#
# The whole tab is built on the router's hostname being better evidence than
# its address. A local traceroute hands us those hostnames because the
# traceroute binary resolves them itself. RIPE Atlas does not: a hop in an
# Atlas result carries an address and nothing else.
#
# Found by running the first live trace to heise.de. Every hostname column was
# empty, so Hoiho and the site-code table had nothing to work on, every hop
# fell back to the IP database, and the Marseille router came out as "FR" while
# the Singapore and Paris hops came out unplaced. The headline feature was
# silently inert on the primary path.
#
# So any hop that has a public address and no name gets one here. This also
# fixes the same gap for a pasted "traceroute -n" or "tracert -d", where the
# user asked their own tool not to resolve.
#
# Bounded and best effort: a resolver that is slow or unhappy costs the trace a
# few hundred milliseconds and some hostnames, never the result.
REVERSE_DNS_CONCURRENCY = 8
REVERSE_DNS_TIMEOUT = 2.0
# One trace is at most 30 hops. The cap is here so a pasted trace cannot turn
# into an unbounded fan-out of DNS queries.
REVERSE_DNS_MAX = 40


def _ptr_sync(addr: str) -> str | None:
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = REVERSE_DNS_TIMEOUT
        resolver.timeout = REVERSE_DNS_TIMEOUT
        answer = resolver.resolve(dns.reversename.from_address(addr), "PTR")
        for record in answer:
            name = str(record).rstrip(".")
            if name:
                return name
    except Exception:
        return None
    return None


async def reverse_dns(addresses: list[str]) -> dict:
    """PTR names for public addresses. Never raises, never blocks for long."""
    wanted = [a for a in dict.fromkeys(addresses) if a][:REVERSE_DNS_MAX]
    if not wanted:
        return {}
    semaphore = asyncio.Semaphore(REVERSE_DNS_CONCURRENCY)
    loop = asyncio.get_running_loop()

    async def one(addr: str):
        async with semaphore:
            return await loop.run_in_executor(None, _ptr_sync, addr)

    results = await asyncio.gather(*[one(a) for a in wanted],
                                   return_exceptions=True)
    return {addr: name for addr, name in zip(wanted, results)
            if isinstance(name, str) and name}


# --------------------------------------------------------------- place naming ---

def _hoiho_place(record: dict) -> str | None:
    parts = [p for p in (record.get("place"), record.get("st"), record.get("cc")) if p]
    return ", ".join(parts) if parts else None


def _ip_place(record: dict) -> str | None:
    parts = [p for p in (record.get("city"), record.get("cc")) if p]
    return ", ".join(parts) if parts else None


# ------------------------------------------------------------------ the pass ---

def _blank_location(hop: Hop) -> dict:
    return {
        "hop": hop.hop,
        "addresses": list(hop.addresses),
        "address": hop.addresses[0] if hop.addresses else None,
        "hostnames": list(hop.hostnames),
        "hostname": hop.hostnames[0] if hop.hostnames else None,
        "min_rtt_ms": hop.min_rtt_ms,
        "avg_rtt_ms": hop.avg_rtt_ms,
        "sent": hop.sent,
        "lost": hop.lost,
        "loss_pct": hop.loss_pct,
        "codes": list(hop.codes),
        "source": SOURCE_UNRESOLVED,
        "lat": None,
        "lon": None,
        "place": None,
        "cc": None,
        "distance_km": None,
        "rtt_budget_km": None,
        "annotations": [],
        "reason": None,
        # Every candidate that was considered and what happened to it, so a
        # rejection is auditable rather than a hop that silently vanished.
        "candidates": [],
    }


def _name_of(hop: Hop, addr: str) -> str | None:
    """The hostname that goes with *addr* at *hop*: the one it was printed or
    resolved with, the hop's only name when only one router answered, or none
    (another router's name next to this address would say the wrong thing)."""
    for name, owner in hop.named.items():
        if owner == addr:
            return name
    return hop.hostnames[0] if hop.hostnames and len(hop.addresses) <= 1 else None


def _reject_reason(distance: float | None, budget: float | None) -> str:
    if distance is None or budget is None:
        return ANNOT_RTT_IMPOSSIBLE
    return (f"{ANNOT_RTT_IMPOSSIBLE}: {distance:,.0f} km away but the round trip "
            f"allows at most {budget:,.0f} km")


def locate_hops(hops: list[Hop], hoiho_records: dict, ip_records: dict,
                origin: tuple[float, float] | None, slack_km: float = SLACK_KM) -> list[dict]:
    """Resolve every hop to a location, source and set of annotations.

    Pure: every upstream answer is passed in, so this is the function the tests
    drive directly and the one that holds the ordering rule (hostname, then IP
    database, then nothing) and the physics bound.
    """
    located: list[dict] = []

    for hop in hops:
        entry = _blank_location(hop)

        if not hop.addresses and not hop.hostnames:
            entry["reason"] = "the hop did not answer, so there is nothing to locate"
            located.append(entry)
            continue

        # A private, CGNAT or otherwise non-routable hop is placed at the origin
        # and nothing is queried about it: it is inside the operator's own house
        # or their ISP's, we already know where that is, and asking a third
        # party would be asking about the operator's own network.
        classes = {classify_address(a) for a in hop.addresses}
        if hop.addresses and classes == {SOURCE_LOCAL}:
            entry["source"] = SOURCE_LOCAL
            entry["annotations"] = [ANNOT_LOCAL]
            entry["place"] = ANNOT_LOCAL
            if origin is not None:
                entry["lat"], entry["lon"] = origin
            entry["reason"] = "private, CGNAT or reserved address, not geolocated"
            located.append(entry)
            continue

        public = [a for a in hop.addresses if classify_address(a) == "public"]

        # ---- source 1: the router hostname, via Hoiho
        for hostname in hop.hostnames:
            if not is_routable_hostname(hostname):
                continue
            record = hoiho_records.get(hostname)
            if not record or not record.get("located"):
                entry["candidates"].append({
                    "source": SOURCE_HOIHO, "hostname": hostname,
                    "accepted": False,
                    "why": "no Hoiho rule matched this hostname"
                           if record is not None else "Hoiho did not answer",
                })
                continue
            lat, lon = record["lat"], record["lng"]
            allowed, distance, budget = rtt_allows(origin, lat, lon, hop.min_rtt_ms, slack_km)
            candidate = {"source": SOURCE_HOIHO, "hostname": hostname,
                         "place": _hoiho_place(record), "lat": lat, "lon": lon,
                         "distance_km": distance, "rtt_budget_km": budget,
                         "accepted": allowed,
                         "match_strs": record.get("match_strs") or [],
                         "match_meanings": record.get("match_meanings") or []}
            if not allowed:
                candidate["why"] = _reject_reason(distance, budget)
                entry["candidates"].append(candidate)
                continue
            entry["candidates"].append(candidate)
            entry.update({
                "source": SOURCE_HOIHO, "lat": lat, "lon": lon,
                # The hostname that actually produced this placement, which on
                # an ECMP hop is not always the first one the hop answered
                # from. Showing hostnames[0] next to a place derived from
                # hostnames[1] reads as a contradiction.
                "hostname": hostname, "address": hop.named.get(hostname, entry["address"]),
                "place": _hoiho_place(record), "cc": record.get("cc"),
                "distance_km": distance, "rtt_budget_km": budget,
                "match_strs": record.get("match_strs") or [],
                "match_meanings": record.get("match_meanings") or [],
            })
            break

        # ---- source 2: the carrier's own site code in the hostname
        #
        # Between Hoiho and the IP database, because it is the carrier naming
        # its own site, which beats a registry entry; and after Hoiho, because
        # Hoiho is the broader, externally validated ruleset and this table is
        # a handful of carriers.
        if entry["source"] == SOURCE_UNRESOLVED:
            for hostname in hop.hostnames:
                if not is_routable_hostname(hostname):
                    continue
                record = sitecodes.lookup(hostname)
                if not record:
                    continue
                lat, lon = record["lat"], record["lon"]
                allowed, distance, budget = rtt_allows(origin, lat, lon, hop.min_rtt_ms, slack_km)
                candidate = {"source": SOURCE_SITE_CODE, "hostname": hostname,
                             "place": record["place"], "lat": lat, "lon": lon,
                             "distance_km": distance, "rtt_budget_km": budget,
                             "accepted": allowed, "carrier": record["carrier"],
                             "code": record["code"], "source_ref": record["source_ref"]}
                if not allowed:
                    candidate["why"] = _reject_reason(distance, budget)
                    entry["candidates"].append(candidate)
                    continue
                entry["candidates"].append(candidate)
                entry.update({
                    "source": SOURCE_SITE_CODE, "lat": lat, "lon": lon,
                    "hostname": hostname, "address": hop.named.get(hostname, entry["address"]),
                    "place": record["place"], "cc": record["cc"],
                    "distance_km": distance, "rtt_budget_km": budget,
                    "carrier": record["carrier"], "site_code": record["code"],
                    "source_ref": record["source_ref"],
                })
                break

        # ---- source 3: the IP geolocation database
        if entry["source"] == SOURCE_UNRESOLVED:
            for addr in public:
                record = ip_records.get(addr)
                if not record:
                    entry["candidates"].append({
                        "source": SOURCE_IP_DB, "address": addr, "accepted": False,
                        "why": "the IP geolocation database has no location for this address",
                    })
                    continue
                lat, lon = record["lat"], record["lon"]
                allowed, distance, budget = rtt_allows(origin, lat, lon, hop.min_rtt_ms, slack_km)
                provider = record.get("provider") or "ripestat"
                candidate = {"source": SOURCE_IP_DB, "address": addr,
                             "place": _ip_place(record), "lat": lat, "lon": lon,
                             "distance_km": distance, "rtt_budget_km": budget,
                             "accepted": allowed, "provider": provider}
                if not allowed:
                    candidate["why"] = _reject_reason(distance, budget)
                    entry["candidates"].append(candidate)
                    continue
                entry["candidates"].append(candidate)
                entry.update({
                    "source": SOURCE_IP_DB, "lat": lat, "lon": lon,
                    "address": addr, "hostname": _name_of(hop, addr),
                    "place": _ip_place(record), "cc": record.get("cc"),
                    "distance_km": distance, "rtt_budget_km": budget,
                    # Which tier answered: "ripestat" (online) or "dbip" (offline).
                    "ip_provider": provider,
                })
                if not record.get("city"):
                    # The database knew the country and nothing finer: its
                    # coordinates are the country's centroid, not a city. Said
                    # so explicitly, so no renderer draws it like a city hop.
                    entry["precision"] = PRECISION_COUNTRY
                break

        # ---- nothing survived
        if entry["source"] == SOURCE_UNRESOLVED:
            rejected = [c for c in entry["candidates"] if not c.get("accepted")]
            impossible = [c for c in rejected if ANNOT_RTT_IMPOSSIBLE in (c.get("why") or "")]
            if impossible:
                entry["annotations"] = [ANNOT_RTT_IMPOSSIBLE]
                entry["reason"] = impossible[0]["why"]
            elif rejected:
                entry["reason"] = rejected[0]["why"]
            else:
                entry["reason"] = "no hostname rule and no IP database entry"

        located.append(entry)

    return located


# ------------------------------------------------------------------- anycast ---

def plausible_region(origin: tuple[float, float], budget_km: float) -> dict | None:
    """The most populous bundled city within *budget_km* of the origin."""
    from routemap_engine import cities
    for row in cities._table():          # sorted by population, largest first
        city = cities._as_dict(row)
        if haversine_km(origin[0], origin[1], city["lat"], city["lon"]) <= budget_km:
            return city
    return None


def anycast_text(region: str, registered: str | None, distance_km: float, rtt_ms: float,
                 past: str | None = None) -> str:
    where = f"registered in {registered}, " if registered else "registered "
    return (f"likely anycast, served from near {region} ({where}{distance_km:,.0f} km away, but answered in "
            f"{rtt_ms:.0f} ms" + (f", {past}" if past else "") + ")")


def place_anycast(located: list[dict], origin: tuple[float, float] | None,
                  destination: str | None) -> list[dict]:
    """Place the destination when it answered faster than its registered
    location allows: the IP database's place was rejected by the round trip
    from the origin, which for a content network's address means the answer
    came from a node near the origin (bbc.com's Fastly address from Manila,
    26 Oct 2026: 5 to 10 ms, registered in Montreal). Placed at the largest
    city the RTT reaches, with source "anycast". Reached through a placed
    hop, only the RTT added past that hop counts, from that hop's place: from
    Manila at 8 ms the whole budget reaches Shantou, while the hop before it
    answered at 7.9 ms in Pasig (Mac, 26 Oct 2026). Only the destination: a
    router that answers too fast is a wrong record, not anycast. Edits the
    rows in place."""
    if origin is None or not destination:
        return located
    for index, entry in enumerate(located):
        if (entry.get("address") != destination or entry.get("source") != SOURCE_UNRESOLVED
                or entry.get("min_rtt_ms") is None):
            continue
        registered = next((c for c in entry.get("candidates") or []
                           if c.get("source") == SOURCE_IP_DB and c.get("address") == destination
                           and not c.get("accepted") and c.get("distance_km") is not None
                           and c.get("rtt_budget_km") is not None and c["distance_km"] > c["rtt_budget_km"]), None)
        if registered is None:
            continue
        anchor = next((e for e in reversed(located[:index])
                       if e.get("lat") is not None and e.get("min_rtt_ms") is not None
                       and e.get("source") in (SOURCE_HOIHO, SOURCE_SITE_CODE, SOURCE_IP_DB, SOURCE_LOCAL)), None)
        past = None
        if anchor is not None:
            added = max(0.0, entry["min_rtt_ms"] - anchor["min_rtt_ms"])
            city = plausible_region((anchor["lat"], anchor["lon"]), max_distance_km(added))
            if anchor.get("source") != SOURCE_LOCAL:
                past = f"{added:.0f} ms past hop {anchor['hop']} ({anchor.get('place') or 'placed'})"
        else:
            city = plausible_region(origin, registered["rtt_budget_km"])
        if city is None:
            continue
        distance = round(haversine_km(origin[0], origin[1], city["lat"], city["lon"]), 1)
        why = anycast_text(city["display"], registered.get("place"), registered["distance_km"], entry["min_rtt_ms"],
                           past)
        entry["candidates"].append({"source": SOURCE_ANYCAST, "address": destination, "place": city["display"],
                                    "lat": city["lat"], "lon": city["lon"], "distance_km": distance,
                                    "rtt_budget_km": registered["rtt_budget_km"], "accepted": True})
        entry.update({"source": SOURCE_ANYCAST, "lat": city["lat"], "lon": city["lon"], "place": city["display"],
                      "cc": city["cc"], "distance_km": distance, "rtt_budget_km": registered["rtt_budget_km"],
                      "reason": why})
        entry["annotations"] = [a for a in entry.get("annotations") or [] if a != ANNOT_RTT_IMPOSSIBLE]
    return located


def place_by_neighbours(located: list[dict], origin: tuple[float, float] | None) -> list[dict]:
    """Place a hop no source could place when the hops either side of it are
    placed in one city: the packet went from that city to that city, so the
    router in between is very likely there too (ODIN, heise.de, 26 Oct 2026:
    62.115.153.153, Arelion's link to Plus.line, named with no site code and
    put in Chicago by DB-IP, which the RTT rules out, between two Frankfurt
    hops). Its own RTT must allow the place. Only answered public hops;
    neighbours placed by a source at city level, never by this rule or as
    anycast. Edits the rows in place."""
    placed_by = (SOURCE_HOIHO, SOURCE_SITE_CODE, SOURCE_IP_DB)

    def answered(e):
        return e.get("min_rtt_ms") is not None and (e.get("address") or e.get("addresses"))

    def usable(e):
        return (e is not None and e.get("source") in placed_by and e.get("lat") is not None
                and e.get("precision") != PRECISION_COUNTRY)
    for index, entry in enumerate(located):
        if entry.get("source") != SOURCE_UNRESOLVED or not answered(entry):
            continue
        addrs = entry.get("addresses") or [entry.get("address")]
        if not any(a and classify_address(a) == "public" for a in addrs):
            continue
        # A router that answered at several hops in a row is one run: its
        # neighbours are the first hops either side with another address.
        prev = next((e for e in reversed(located[:index]) if answered(e) and e.get("address") != entry.get("address")),
                    None)
        nxt = next((e for e in located[index + 1:] if answered(e) and e.get("address") != entry.get("address")), None)
        if not (usable(prev) and usable(nxt)):
            continue
        if haversine_km(prev["lat"], prev["lon"], nxt["lat"], nxt["lon"]) > NEIGHBOURS_SAME_CITY_KM:
            continue
        at = prev if prev["source"] in (SOURCE_HOIHO, SOURCE_SITE_CODE) or \
            nxt["source"] not in (SOURCE_HOIHO, SOURCE_SITE_CODE) else nxt
        allowed, distance, budget = rtt_allows(origin, at["lat"], at["lon"], entry["min_rtt_ms"])
        if not allowed:
            continue
        ruled_out = next((c for c in entry.get("candidates") or []
                          if c.get("source") == SOURCE_IP_DB and not c.get("accepted") and c.get("place")), None)
        why = (f"inferred from neighbours: between hop {prev['hop']} ({prev.get('place')}) and hop "
               f"{nxt['hop']} ({nxt.get('place')})"
               + (f"; the IP database's {ruled_out['place']} is ruled out" if ruled_out else "")
               + "; no source places it")
        if "candidates" in entry:
            entry["candidates"].append({"source": SOURCE_NEIGHBOURS, "place": at.get("place"), "lat": at["lat"],
                                        "lon": at["lon"], "distance_km": distance, "rtt_budget_km": budget,
                                        "accepted": True})
        entry.update({"source": SOURCE_NEIGHBOURS, "lat": at["lat"], "lon": at["lon"], "place": at.get("place"),
                      "cc": at.get("cc"), "reason": why})
        if "distance_km" in entry:
            entry["distance_km"], entry["rtt_budget_km"] = distance, budget
        if "annotations" in entry:
            entry["annotations"] = [a for a in entry["annotations"] if a != ANNOT_RTT_IMPOSSIBLE]
    return located


def share_inferred(rows: list[dict], origin: tuple[float, float] | None) -> None:
    """One address, one place: a router placed from its neighbours on one row
    is placed there on every row it is unplaced on, where that row's RTT
    allows it (ODIN path K reaches 62.115.153.153 from Copenhagen across a
    silent hop; the router is the one other paths put in Frankfurt)."""
    inferred = {}
    for e in rows:
        if e.get("source") == SOURCE_NEIGHBOURS and e.get("address"):
            inferred.setdefault(e["address"], e)
    for e in rows:
        src = inferred.get(e.get("address"))
        if src is None or e is src or e.get("source") != SOURCE_UNRESOLVED or e.get("min_rtt_ms") is None:
            continue
        allowed, distance, budget = rtt_allows(origin, src["lat"], src["lon"], e["min_rtt_ms"])
        if not allowed:
            continue
        e.update({k: src.get(k) for k in ("source", "lat", "lon", "place", "cc", "reason")})
        if "distance_km" in e:
            e["distance_km"], e["rtt_budget_km"] = distance, budget
        if "annotations" in e:
            e["annotations"] = [a for a in e["annotations"] if a != ANNOT_RTT_IMPOSSIBLE]


def destination_of(target: str | None) -> str | None:
    """*target* when it is an address (a traceroute or tracert banner's)."""
    try:
        return str(ipaddress.ip_address((target or "").strip("[]()")))
    except ValueError:
        return None


# ----------------------------------------------------------------- annotating ---

# The neighbour check: two placed hops this close count as "the same area",
# and a hop between them this far from both is a detour that has to be paid for
# in RTT.
NEIGHBOUR_SAME_AREA_KM = 500.0
NEIGHBOUR_DETOUR_KM = 1500.0
_PLACED_SOURCES = (SOURCE_HOIHO, SOURCE_SITE_CODE, SOURCE_IP_DB, SOURCE_ANYCAST)


def neighbour_check(located: list[dict]) -> list[dict]:
    """Reject an IP database placement its neighbours rule out.

    The origin bound in :func:`rtt_allows` asks only whether a place is
    reachable from where the trace started. A database that answers with an
    address's registered location can pass that and still be impossible in
    context: heise's hop 12 sits between two Frankfurt hops, and DB-IP places
    it in Chicago. Getting from Frankfurt to Chicago and back costs at least
    ``distance / KM_PER_MS_ROUND_TRIP`` ms, so when the hop's minimum RTT rose
    by less than that over the previous placed hop, and the next placed hop
    is back in the same area, the detour did not happen.

    Only IP database placements are checked: a hostname rule names the router
    itself, and is stronger evidence than a neighbour's RTT.
    """
    def placed(e):
        return e.get("source") in _PLACED_SOURCES and e.get("lat") is not None

    # A detour can be one hop or a run of consecutive database placements at
    # the same point (a router that answered twice, heise's hops 11 and 12 in
    # "Chicago" on 4 Oct). The run is judged as one: its lowest RTT against the
    # placed hop before it, and the placed hop after it.
    i = 0
    while i < len(located):
        entry = located[i]
        if entry.get("source") != SOURCE_IP_DB or entry.get("lat") is None:
            i += 1
            continue
        j = i
        while (j + 1 < len(located) and located[j + 1].get("source") == SOURCE_IP_DB
               and located[j + 1].get("lat") == entry["lat"] and located[j + 1].get("lon") == entry["lon"]):
            j += 1
        run = located[i:j + 1]
        i = j + 1
        rtts = [e["min_rtt_ms"] for e in run if e.get("min_rtt_ms") is not None]
        if not rtts:
            continue
        start = located.index(run[0])
        prev = next((e for e in reversed(located[:start]) if placed(e) and e.get("min_rtt_ms") is not None), None)
        nxt = next((e for e in located[start + len(run):] if placed(e)), None)
        if prev is None or nxt is None:
            continue
        same_area = haversine_km(prev["lat"], prev["lon"], nxt["lat"], nxt["lon"]) <= NEIGHBOUR_SAME_AREA_KM
        away_prev = haversine_km(prev["lat"], prev["lon"], entry["lat"], entry["lon"])
        away_next = haversine_km(nxt["lat"], nxt["lon"], entry["lat"], entry["lon"])
        if min(away_prev, away_next) < NEIGHBOUR_DETOUR_KM:
            continue
        needed = away_prev / KM_PER_MS_ROUND_TRIP
        rose = min(rtts) - prev["min_rtt_ms"]
        span = (f"hop {run[0]['hop']}" if len(run) == 1 else f"hops {run[0]['hop']} to {run[-1]['hop']}")
        same = "" if len(run) == 1 else f" ({span} answered from the same place)"
        # The next placed hop is reached through this one: its probes went out
        # by way of the detour, so its RTT over the previous hop's covers at
        # least the detour's extra distance one way, whatever way the replies
        # came back. A hop that answers its own probes slowly (ICMP at low
        # priority) can pass the first test and fail this one: ODIN's hop 12,
        # 281 ms "in Chicago" between Frankfurt at 201 ms and 247 ms.
        detour = away_prev + away_next - haversine_km(prev["lat"], prev["lon"], nxt["lat"], nxt["lon"])
        needed_next = detour / (2 * KM_PER_MS_ROUND_TRIP)
        rose_next = (nxt["min_rtt_ms"] - prev["min_rtt_ms"]) if nxt.get("min_rtt_ms") is not None else None
        # The first test asks only for a hop between two in one area (out and
        # back); the second holds wherever the neighbours are.
        first_fails = same_area and rose < needed
        if not first_fails and (rose_next is None or rose_next >= needed_next):
            continue
        if first_fails:
            why = (f"{ANNOT_RTT_IMPOSSIBLE}: {away_prev:,.0f} km from hop {prev['hop']} "
                   f"({prev.get('place') or 'placed'}) and back again by hop {nxt['hop']}, "
                   f"which needs {needed:,.0f} ms more RTT; it rose {max(rose, 0):,.0f} ms" + same)
        else:
            why = (f"{ANNOT_RTT_IMPOSSIBLE}: hop {nxt['hop']} ({nxt.get('place') or 'placed'}) is reached "
                   f"through it, and the detour from hop {prev['hop']} ({prev.get('place') or 'placed'}) "
                   f"adds {detour:,.0f} km out, at least {needed_next:,.0f} ms; hop {nxt['hop']} is only "
                   f"{max(rose_next, 0):,.1f} ms past hop {prev['hop']}" + same)
        for e in run:
            for cand in e["candidates"]:
                if cand.get("source") == SOURCE_IP_DB and cand.get("accepted"):
                    cand["accepted"] = False
                    cand["why"] = why
            for key in ("lat", "lon", "place", "cc", "distance_km", "rtt_budget_km"):
                e[key] = None
            for key in ("ip_provider", "precision"):
                e.pop(key, None)
            e["source"] = SOURCE_UNRESOLVED
            e["annotations"] = [ANNOT_RTT_IMPOSSIBLE]
            e["reason"] = why
    return located


def annotate(located: list[dict]) -> list[dict]:
    """Add the three read-this-correctly annotations, in place.

    Reads only what :func:`locate_hops` produced, so it is independently
    testable and cannot accidentally depend on an upstream.
    """
    count = len(located)

    for index, entry in enumerate(located):
        rtt = entry.get("min_rtt_ms")

        # ---- RTT inflation, versus the following hop.
        #
        # A hop slower than the hop *behind* it has not moved: the packet got
        # further in less time afterwards, which can only mean this hop's own
        # reply came back a different way. The hop is annotated and left exactly
        # where it was placed, because the inflation is in the return path and
        # says nothing about where the router is.
        if rtt is not None:
            following = next((located[j].get("min_rtt_ms")
                              for j in range(index + 1, count)
                              if located[j].get("min_rtt_ms") is not None), None)
            if (following is not None
                    and rtt > following + INFLATION_ABS_MS
                    and rtt > following * INFLATION_FACTOR):
                _add(entry, ANNOT_ASYMMETRIC,
                     f"{rtt:.1f} ms here but {following:.1f} ms at a later hop")

            # ---- a sharp jump against the previous hop in the same place.
            previous = located[index - 1] if index else None
            if (previous is not None
                    and previous.get("min_rtt_ms") is not None
                    and previous.get("place")
                    and previous.get("place") == entry.get("place")
                    and rtt > previous["min_rtt_ms"] + INFLATION_ABS_MS
                    and rtt > previous["min_rtt_ms"] * INFLATION_FACTOR):
                _add(entry, ANNOT_ASYMMETRIC,
                     f"{rtt:.1f} ms against {previous['min_rtt_ms']:.1f} ms at the "
                     f"previous hop in the same location")

        # ---- loss here, less of it later: the router is rate-limiting its own
        # replies rather than dropping traffic.
        #
        # The test is against the BEST later hop, not against all of them. If
        # any hop further down the path answered with less loss, then packets
        # were getting through this one, so the loss measured here is the
        # router declining to answer and not the path dropping traffic. An
        # earlier version required every later hop to be clean, which missed
        # the common case of two rate-limiting routers on one path: each one
        # hid the other.
        #
        # A hop at 100% loss did not answer at all and is not evidence about
        # the path, so it is excluded from the comparison.
        loss = entry.get("loss_pct")
        if loss and loss < 100.0:
            later = [located[j].get("loss_pct") for j in range(index + 1, count)]
            answered_later = [l for l in later if l is not None and l < 100.0]
            if answered_later and min(answered_later) < loss:
                best = min(answered_later)
                _add(entry, ANNOT_ICMP_LIMIT,
                     f"{loss:.0f}% loss here but only {best:.0f}% at a later hop, "
                     f"so the packets were getting through")

    # ---- a tail that never answers.
    #
    # Scanned from the end so it marks the run of silent hops rather than every
    # unanswered hop in the middle of the trace, which is a different thing (a
    # router that does not send time-exceeded at all, with the path continuing
    # right through it).
    tail_start = count
    while tail_start > 0:
        candidate = located[tail_start - 1]
        if candidate.get("loss_pct") == 100.0 or not candidate.get("addresses"):
            tail_start -= 1
            continue
        break
    if tail_start < count:
        for entry in located[tail_start:]:
            _add(entry, ANNOT_NO_ICMP,
                 "the last hops of the trace never replied, so the destination "
                 "or something in front of it is not answering ICMP")

    return located


def _pct(value: float) -> str:
    """A loss figure as text: one decimal under 10%, so 0.5% never reads as 0%.

    The choice is made on the value rounded to one decimal, not the raw value,
    so 9.96% and 10.0% both read "10%" and the precision never flips at the
    boundary.
    """
    shown = round(value, 1)
    return f"{shown:.1f}%" if shown < 10 else f"{value:.0f}%"


def loss_verdict(located: list[dict]) -> dict:
    """The route's loss, read the way :func:`annotate` reads each hop.

    Per hop, :func:`annotate` marks loss as ICMP rate limiting when ANY later
    hop that answered shows less loss than this one (the best later hop, not
    every later hop, so two rate-limiting routers on one path do not hide each
    other). For the route, only the loss measured at the destination counts:
    whatever is lost on the way and still missing at the end. Loss that is gone
    by the end was a router declining to answer.

    Returns ``{"loss_pct", "reached", "rate_limited", "last_hop", "text"}``:

    * ``loss_pct``: loss at the destination, or None when the destination did
      not answer (a silent tail) or the trace carries no loss figures.
    * ``reached``: whether the last hop of the trace answered.
    * ``rate_limited``: hop numbers marked as ICMP rate limiting.
    * ``last_hop``: the number of the last hop that answered, or None.
    * ``text``: one plain sentence for the summary and the exports.
    """
    rate_limited = [e.get("hop") for e in located if ANNOT_ICMP_LIMIT in (e.get("annotations") or [])]
    answered = [e for e in located
                if e.get("addresses") and e.get("loss_pct") is not None and e["loss_pct"] < 100.0]
    last = answered[-1] if answered else None
    reached = bool(located) and last is not None and last is located[-1]
    loss = last.get("loss_pct") if (reached and last is not None) else None
    limited = ""
    if rate_limited:
        listed = ", ".join(str(n) for n in rate_limited)
        limited = (f" Loss shown at hop{'s' if len(rate_limited) > 1 else ''} {listed} "
                   "is ICMP rate limiting, not real loss.")
    if not located or last is None:
        text = "No hop answered, so the trace says nothing about loss."
    elif not reached:
        text = ("The destination did not answer, so loss to it is unknown." + limited)
    elif not loss:
        text = "No loss to the destination." + limited
    else:
        text = f"{_pct(loss)} loss persists to the destination." + limited
    return {"loss_pct": loss, "reached": reached, "rate_limited": rate_limited,
            "last_hop": None if last is None else last.get("hop"), "text": text}


def _add(entry: dict, label: str, detail: str) -> None:
    if label not in entry["annotations"]:
        entry["annotations"].append(label)
    notes = entry.setdefault("annotation_details", [])
    note = f"{label}: {detail}"
    if note not in notes:
        notes.append(note)


# ------------------------------------------------------------------ sources ---

HoihoFn = Callable[[list[str]], Awaitable[tuple[dict, "str | None"]]]
AddressFn = Callable[[list[str]], Awaitable[dict]]
# progress(source, state, detail): source is "reverse-dns", "hoiho" or "ip-db";
# state is "started", "done", "timeout", "failed" or "off".
ProgressFn = Callable[[str, str, "str | None"], None]


@dataclass(frozen=True)
class Sources:
    """The network sources a resolve may use. ``None`` means switched off.

    Each callable takes a list and returns what the matching engine function
    returns, so a caller can wrap, cache or replace any of them.
    """
    hoiho: HoihoFn | None = None
    ip_db: AddressFn | None = None
    ptr: AddressFn | None = None
    hoiho_budget: float = HOIHO_BUDGET_SECONDS
    ip_db_budget: float = IP_DB_BUDGET_SECONDS
    ptr_budget: float = REVERSE_DNS_BUDGET_SECONDS


# Offline: only the bundled site-code table and the local/private classification.
OFFLINE = Sources()


def default_sources(*, user_agent: str = DEFAULT_USER_AGENT, cache: Cache | None = None,
                    use_hoiho: bool = True, use_ip_db: bool = True, use_ptr: bool = True,
                    hoiho_base_url: str = hoiho.DEFAULT_BASE_URL,
                    http_timeout: float = DEFAULT_HTTP_TIMEOUT,
                    offline_city=None) -> Sources:
    """The live sources, configured. Nothing is contacted until a resolve runs.

    *offline_city* is an :class:`~routemap_engine.offline.OfflineCity` (or any
    callable with the ``ip_db`` signature). When given, it answers first and
    the online IP database is asked only for what it missed; with
    ``use_ip_db=False`` it still answers, and nothing goes online.
    """
    from routemap_engine.offline import layered_ip_db
    client = hoiho.Hoiho(base_url=hoiho_base_url, user_agent=user_agent, cache=cache)

    async def online_ip_db(addresses: list[str]) -> dict:
        return await ip_geolocate(addresses, user_agent=user_agent, timeout=http_timeout)

    online = online_ip_db if use_ip_db else None
    ip_db = layered_ip_db(offline_city, online) if (offline_city or online) else None
    return Sources(hoiho=client.lookup if use_hoiho else None,
                   ip_db=ip_db,
                   ptr=reverse_dns if use_ptr else None)


def _notify(progress: ProgressFn | None, source: str, state: str,
            detail: str | None = None) -> None:
    if progress is None:
        return
    try:
        progress(source, state, detail)
    except Exception as exc:  # noqa: BLE001 - a broken listener must not fail a trace
        log.warning("progress callback raised for %s: %s", source, exc)


async def _within(budget: float, coro, label: str, fallback,
                  progress: ProgressFn | None = None):
    """Run *coro* under a hard ceiling. On timeout, return *fallback*.

    Wrapping rather than trusting each client's own timeout: a client timeout
    applies per request, and a source that makes several requests can still run
    long enough to outlive whatever is waiting for it. On a server that is a
    proxy timeout and a killed worker (FalconEye v3.35.0's 502); on the desktop
    it is a window that looks frozen.
    """
    _notify(progress, label, "started")
    try:
        result = await asyncio.wait_for(coro, timeout=budget)
    except asyncio.TimeoutError:
        log.warning("event=routemap_source_timeout source=%s budget=%.0fs; "
                    "its hops are reported unresolved", label, budget)
        _notify(progress, label, "timeout", f"no answer within {budget:.0f}s")
        return fallback
    except Exception as exc:
        log.warning("event=routemap_source_failed source=%s error=%s", label, exc)
        _notify(progress, label, "failed", str(exc))
        return fallback
    _notify(progress, label, "done")
    return result


async def resolve(hops: list[Hop], origin: tuple[float, float] | None,
                  sources: Sources | None = None,
                  progress: ProgressFn | None = None, slack_km: float = SLACK_KM) -> dict:
    """Locate and annotate a parsed trace.

    Hoiho and the IP database are asked concurrently for everything that could
    need them, then :func:`locate_hops` decides per hop which answer to use.
    Asking both up front costs one extra IP lookup for a hop the hostname
    already placed, and buys the fallback being available the moment the
    physics bound rejects a hostname location, instead of a second round trip
    in the middle of the decision.

    *sources* defaults to :func:`default_sources`; pass :data:`OFFLINE` for a
    run that contacts nothing.
    """
    hoiho_records, ruleset, ip_records, _names = await gather_records(hops, sources, progress)
    located = annotate(neighbour_check(locate_hops(hops, hoiho_records, ip_records, origin, slack_km)))
    return {"hops": located, "hoiho_ruleset_date": ruleset, "loss": loss_verdict(located)}


async def gather_records(hops: list[Hop], sources: Sources | None = None,
                         progress: ProgressFn | None = None) -> tuple[dict, str | None, dict, dict]:
    """Ask every source once for everything *hops* could need:
    (hoiho records, ruleset date, IP records, reverse-DNS names by address).
    Fills in missing hostnames on *hops* as a side effect, as before 0.7.0.
    Path discovery uses the same records for every path it found, so no
    address is looked up twice."""
    if sources is None:
        sources = default_sources()
    names: dict = {}

    # Fill in the names the source did not give us, so the hostname-first
    # sources have something to work on. Atlas results carry no names at all,
    # and "traceroute -n" was asked not to produce them.
    unnamed = [addr for hop in hops if not hop.hostnames
               for addr in hop.addresses if classify_address(addr) == "public"]
    if sources.ptr is None:
        _notify(progress, "reverse-dns", "off")
    elif unnamed:
        resolved = await _within(sources.ptr_budget, sources.ptr(unnamed),
                                 "reverse-dns", {}, progress)
        if isinstance(resolved, dict) and resolved:
            names.update(resolved)
            for hop in hops:
                if hop.hostnames:
                    continue
                for addr in hop.addresses:
                    name = resolved.get(addr)
                    if name:
                        hop.add_named(name, addr)
            log.info("event=routemap_reverse_dns asked=%d resolved=%d",
                     len(set(unnamed)), len(resolved))

    hostnames, addresses = [], []
    for hop in hops:
        for name in hop.hostnames:
            if is_routable_hostname(name):
                hostnames.append(name)
        for addr in hop.addresses:
            if classify_address(addr) == "public":
                addresses.append(addr)

    async def _off(value):
        return value

    # Both sources at once, each under its own ceiling, neither able to hold
    # the trace open past it.
    if sources.hoiho is None:
        _notify(progress, "hoiho", "off")
        hoiho_job = _off(({}, None))
    else:
        hoiho_job = _within(sources.hoiho_budget, sources.hoiho(hostnames),
                            "hoiho", ({}, None), progress)
    if sources.ip_db is None:
        _notify(progress, "ip-db", "off")
        ip_job = _off({})
    else:
        ip_job = _within(sources.ip_db_budget, sources.ip_db(addresses),
                         "ip-db", {}, progress)

    hoiho_result, ip_records = await asyncio.gather(hoiho_job, ip_job)
    hoiho_records, ruleset = hoiho_result if isinstance(hoiho_result, tuple) else ({}, None)
    if not isinstance(ip_records, dict):
        ip_records = {}
    return hoiho_records, ruleset, ip_records, names


def first_located(located: list[dict]) -> tuple[float, float] | None:
    """The first hop with a public location, as an anchor of last resort.

    Used only when a caller supplies no origin at all, which in practice means
    a scripted request or a pasted trace with no origin set. Deliberately NOT a
    server's location, which would be a confident lie about where the trace
    started.
    """
    for entry in located:
        if entry.get("source") in (SOURCE_HOIHO, SOURCE_SITE_CODE, SOURCE_IP_DB) \
                and entry.get("lat") is not None:
            return (entry["lat"], entry["lon"])
    return None
