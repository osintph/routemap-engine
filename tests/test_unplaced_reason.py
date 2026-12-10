"""Every hop that is not placed says why (0.10.0).

A FalconEye trace from Manila to OVH showed a hop several routers answered
(37.59.16.16) as "not placed" with nothing to explain it: one place per
address cleared the row's placement, because the name it carried was another
router's, and left the reason empty. It also threw away an IP database
placement, which is always looked up by the row's own address.

The class: any route, any sources, any hop with several routers. Every
unresolved hop that answered carries a non-empty reason, and an IP database
placement of the row's own address is kept.
"""
import asyncio
import pathlib

import pytest

from routemap_engine import OFFLINE, analyse
from routemap_engine.geo import SOURCE_IP_DB, SOURCE_UNRESOLVED, Sources
from routemap_engine.model import ANOTHER_ROUTERS_NAME, one_place_per_address

FIX = pathlib.Path(__file__).parent / "fixtures"
ORIGIN = (14.6, 121.0)

# Hop 2: three replies, two routers. The first address has no name of its own;
# the name printed at the hop is the second router's, one no site code places.
SEVERAL = """traceroute to 37.59.0.1 (37.59.0.1), 30 hops max, 60 byte packets
 1  62.115.139.44  180.1 ms  180.2 ms  180.3 ms
 2  37.59.16.16  190.1 ms  be101.rbx-g1-nc5.fr.eu (91.121.128.1)  190.5 ms  37.59.16.16  190.2 ms
 3  37.59.0.1  191.0 ms  191.1 ms  191.2 ms
"""
PLACES = {"62.115.139.44": (1.29, 103.85, "Singapore", "SG"), "37.59.16.16": (50.69, 3.17, "Roubaix", "FR"),
          "91.121.128.1": (50.69, 3.17, "Roubaix", "FR"), "37.59.0.1": (50.69, 3.17, "Roubaix", "FR")}


async def _ip_db(addresses):
    return {a: {"lat": p[0], "lon": p[1], "city": p[2], "cc": p[3]} for a, p in PLACES.items() if a in addresses}


async def _no_ip_db(addresses):
    return {}


async def _no_ptr(addresses):
    return {}


def _unexplained(route):
    return [(h["hop"], h.get("address")) for h in route.hops
            if h.get("source") == SOURCE_UNRESOLVED and h.get("address") and not (h.get("reason") or "").strip()]


TRACES = sorted((FIX / "routemap").glob("*.txt")) + [FIX / "odin_trace_040b2t3.txt"]
SOURCES = {
    "offline": OFFLINE,
    "ip-db": Sources(hoiho=None, ip_db=_ip_db, ptr=_no_ptr),
    "no-ip-db": Sources(hoiho=None, ip_db=_no_ip_db, ptr=_no_ptr),
}


@pytest.mark.parametrize("sources", SOURCES, ids=list(SOURCES))
@pytest.mark.parametrize("trace", [SEVERAL] + TRACES, ids=["several-routers"] + [t.name for t in TRACES])
def test_every_unplaced_hop_says_why(trace, sources):
    text = trace if isinstance(trace, str) else trace.read_text(encoding="utf-8")
    route = asyncio.run(analyse(text, ORIGIN, sources=SOURCES[sources]))
    assert not _unexplained(route), _unexplained(route)


def test_an_ip_database_placement_of_the_rows_own_address_is_kept():
    route = asyncio.run(analyse(SEVERAL, ORIGIN, sources=SOURCES["ip-db"]))
    hop = route.hops[1]
    assert hop["address"] == "37.59.16.16"
    assert (hop["source"], hop["place"]) == (SOURCE_IP_DB, "Roubaix, FR")
    assert hop["hostname"] != "be101.rbx-g1-nc5.fr.eu", "another router's name is not this address's"


def test_a_place_from_another_routers_name_is_dropped_and_said_so():
    """A row of a hop two routers answered, placed by the name printed at the
    hop (the other router's), with nothing placing its own address."""
    row = {"hop": 2, "address": "37.59.16.16", "addresses": ["37.59.16.16", "62.115.140.40"],
           "hostname": "mei-b6-link.ip.twelve99.net", "source": "site-code", "lat": 43.3, "lon": 5.37,
           "place": "Marseille, FR", "cc": "FR", "distance_km": 10000.0, "rtt_budget_km": 19000.0,
           "annotations": [], "reason": None}
    one_place_per_address([row], [], {"62.115.140.40": "mei-b6-link.ip.twelve99.net"})
    assert (row["source"], row["lat"], row["place"], row["hostname"]) == (SOURCE_UNRESOLVED, None, None, None)
    assert row["reason"] == ANOTHER_ROUTERS_NAME
