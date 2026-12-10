"""
One client for every RIPEstat call beyond geolocation: network info, RIR, RPKI
validity, the RIS control-plane view, prefix visibility, BGP update activity,
AS overview, AS neighbours and abuse contacts.

Rules, the same as every engine source:
  - one client, so rate limiting and caching are in one place;
  - every request carries ``sourceapp`` and the caller's User-Agent;
  - every call has a hard timeout and returns None on any failure, which the
    caller shows as "unavailable"; nothing here can fail a trace;
  - answers are cached through the caller's cache (``get``/``set``), keyed by
    endpoint and resource, with per-endpoint lifetimes below;
  - only public addresses, prefixes and AS numbers are ever sent.

Data: RIPE NCC RIPEstat (https://stat.ripe.net), under the RIPEstat Service
Terms and Conditions.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import logging
import re
import time

import httpx

from routemap_engine import clean, httpclient
from routemap_engine.logsafe import tag

log = logging.getLogger(__name__)

BASE = "https://stat.ripe.net/data/{}/data.json"
DEFAULT_TIMEOUT = 8.0
# The heavy endpoints scan route-collector data and are routinely slower than
# the rest; at 8 s they failed often enough to leave a panel empty on one
# machine and filled on another (4 Oct 2026). They get longer and one retry.
SLOW = {"looking-glass": 20.0, "bgp-updates": 20.0, "routing-status": 15.0}
RETRIES = {"looking-glass": 1, "bgp-updates": 1, "routing-status": 1}
MAX_CONCURRENT = 4
MIN_INTERVAL_S = 0.15           # between request starts, across the client

# Cache lifetimes, seconds. Routing data moves; registration data barely does.
TTL = {
    "network-info": 7 * 86400, "rir": 30 * 86400, "rpki-validation": 6 * 3600,
    "looking-glass": 3600, "routing-status": 3600, "bgp-updates": 1800,
    "as-overview": 7 * 86400, "asn-neighbours": 86400, "abuse-contact-finder": 7 * 86400,
}

UNAVAILABLE = "unavailable"

# RIPEstat's Data API docs (stat.ripe.net/docs/data_api, "Regular Usage"):
# sourceapp takes "alphanumeric values with no whitespace and no special
# characters" except hyphens and underscores.
_SOURCEAPP = re.compile(r"[A-Za-z0-9_-]+")


def check_sourceapp(value: str | None) -> str | None:
    """*value* when RIPEstat accepts it as a ``sourceapp``, None when there is
    none. Raises ValueError for anything else, before a request is made."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _SOURCEAPP.fullmatch(value):
        raise ValueError("sourceapp takes letters, digits, hyphens and underscores only")
    return value


class RipeStat:
    def __init__(self, *, user_agent: str, sourceapp: str | None = None, cache=None,
                 timeout: float = DEFAULT_TIMEOUT, transport: httpx.AsyncBaseTransport | None = None,
                 now=time.time):
        self.user_agent, self.sourceapp, self.cache = user_agent, check_sourceapp(sourceapp), cache
        self.timeout = timeout
        self._transport = transport
        self._sem = asyncio.Semaphore(MAX_CONCURRENT)
        self._lock = asyncio.Lock()
        self._last = 0.0
        self._now = now
        # endpoint -> why the last call failed ("timed out after 20 s", "HTTP 503").
        # Shown in the UI so a missing panel always says why.
        self.errors: dict[str, str] = {}

    # ---------------------------------------------------------------- plumbing ---
    def _key(self, endpoint: str, params: dict) -> str:
        return "ripestat:" + endpoint + ":" + "&".join(f"{k}={params[k]}" for k in sorted(params))

    def _cached(self, key: str, endpoint: str):
        if self.cache is None:
            return None
        hit = self.cache.get(key)
        if hit and self._now() - hit.get("t", 0) <= TTL.get(endpoint, 3600):
            return hit.get("data")
        return None

    async def _pace(self):
        async with self._lock:
            wait = self._last + MIN_INTERVAL_S - self._now()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = self._now()

    async def call(self, endpoint: str, **params) -> dict | None:
        """The ``data`` member of one RIPEstat answer, or None."""
        key = self._key(endpoint, params)
        hit = self._cached(key, endpoint)
        if hit is not None:
            return hit
        query = {**params, "sourceapp": self.sourceapp} if self.sourceapp else dict(params)
        limit = max(self.timeout, SLOW.get(endpoint, self.timeout))
        data = None
        for attempt in range(1 + RETRIES.get(endpoint, 0)):
            try:
                async with self._sem:
                    await self._pace()
                    async with httpclient.client(transport=self._transport, timeout=limit,
                                                 headers={"User-Agent": self.user_agent}) as client:
                        response = await asyncio.wait_for(
                            client.get(BASE.format(endpoint), params=query), timeout=limit + 1)
                response.raise_for_status()
                data = response.json().get("data")
                self.errors.pop(endpoint, None)
                break
            except asyncio.TimeoutError:
                self.errors[endpoint] = f"RIPEstat did not answer within {limit:.0f} s"
            except httpx.HTTPStatusError as exc:
                self.errors[endpoint] = f"RIPEstat answered HTTP {exc.response.status_code}"
            except httpx.HTTPError as exc:
                self.errors[endpoint] = f"RIPEstat could not be reached ({type(exc).__name__})"
            except Exception as exc:  # noqa: BLE001 - any failure is "unavailable"
                self.errors[endpoint] = f"RIPEstat's answer could not be read ({type(exc).__name__})"
            log.warning("event=routemap_ripestat_failed endpoint=%s resource=%s attempt=%d error=%s",
                        endpoint, tag(str(params.get("resource", ""))), attempt + 1, self.errors[endpoint])
        if data is None and endpoint not in self.errors:
            self.errors[endpoint] = "RIPEstat returned no data"
        if data is None:
            return None
        if not isinstance(data, dict):
            self.errors[endpoint] = "RIPEstat's answer was not in the expected shape"
            return None
        if self.cache is not None:
            try:
                self.cache.set(key, {"t": self._now(), "data": data})
            except Exception as exc:  # noqa: BLE001
                log.warning("event=routemap_ripestat_cache_failed error=%s", exc)
        return data

    # ---------------------------------------------------------------- endpoints ---
    async def network_info(self, addr: str) -> dict | None:
        """{"prefix": "62.115.0.0/16", "asns": [1299]} for a public address."""
        d = await self.call("network-info", resource=addr)
        net = clean.prefix((d or {}).get("prefix"))
        if not net:
            return None
        return {"prefix": net, "asns": [int(a) for a in d.get("asns") or [] if str(a).isdigit()][:32]}

    async def rir(self, addr: str) -> str | None:
        d = await self.call("rir", resource=addr)
        rows = (d or {}).get("rirs") or []
        return rows[0].get("rir") if rows and isinstance(rows[0], dict) else None

    async def rpki(self, prefix: str, asn: int) -> str | None:
        """"valid", "invalid", "invalid_asn", "invalid_length" or "unknown" (no ROA)."""
        d = await self.call("rpki-validation", resource=f"AS{asn}", prefix=prefix)
        return (d or {}).get("status")

    async def ris_paths(self, prefix: str) -> list[list[int]] | None:
        """AS paths RIPE's route collectors see for *prefix* now."""
        d = await self.call("looking-glass", resource=prefix)
        if d is None:
            return None
        out = []
        for rrc in d.get("rrcs") or []:
            for peer in rrc.get("peers") or []:
                path = [int(x) for x in str(peer.get("as_path") or "").split() if x.isdigit()]
                if path:
                    out.append(path)
        return out

    async def visibility(self, prefix: str) -> dict | None:
        """{"seeing": 324, "total": 324, "share": 1.0} for the prefix's family."""
        d = await self.call("routing-status", resource=prefix)
        v = (d or {}).get("visibility") or {}
        fam = v.get("v6") if ":" in prefix else v.get("v4")
        if not fam or not fam.get("total_ris_peers"):
            return None
        seeing, total = int(fam.get("ris_peers_seeing") or 0), int(fam["total_ris_peers"])
        return {"seeing": seeing, "total": total, "share": seeing / total}

    async def bgp_updates(self, prefix: str, hours: int = 48,
                          end: _dt.datetime | None = None) -> list[str] | None:
        """ISO timestamps of BGP updates for *prefix* over the last *hours*."""
        window = await self.bgp_update_window(prefix, hours, end)
        return None if window is None else window["timestamps"]

    async def bgp_update_window(self, prefix: str, hours: int = 48,
                                end: _dt.datetime | None = None) -> dict | None:
        """{"timestamps": [...], "until": datetime}: the updates, and how far
        RIPEstat's data reaches. RIPEstat ingests route-collector data with a
        lag of a few hours and answers with ``query_endtime`` clamped to what
        it has (asked at 11:24 UTC on 4 Oct 2026, it answered up to 07:59), so
        the hours after ``until`` are not yet known rather than quiet."""
        end = end or _dt.datetime.now(_dt.timezone.utc)
        start = end - _dt.timedelta(hours=hours)
        d = await self.call("bgp-updates", resource=prefix,
                            starttime=start.strftime("%Y-%m-%dT%H:%M"),
                            endtime=end.strftime("%Y-%m-%dT%H:%M"))
        if d is None:
            return None
        until = end
        try:
            got = _dt.datetime.fromisoformat(str(d.get("query_endtime")).replace("Z", "+00:00"))
            if got.tzinfo is None:
                got = got.replace(tzinfo=_dt.timezone.utc)
            until = min(end, got)
        except ValueError:
            pass
        return {"timestamps": [u.get("timestamp") for u in d.get("updates") or [] if u.get("timestamp")],
                "until": until}

    async def as_overview(self, asn: int) -> dict | None:
        d = await self.call("as-overview", resource=f"AS{asn}")
        if not d:
            return None
        return {"holder": d.get("holder"), "announced": bool(d.get("announced"))}

    async def as_neighbours(self, asn: int) -> dict | None:
        d = await self.call("asn-neighbours", resource=f"AS{asn}")
        counts = (d or {}).get("neighbour_counts")
        if not counts:
            return None
        left, right = int(counts.get("left") or 0), int(counts.get("right") or 0)
        return {"upstream": left, "downstream": right, "kind": "transit" if right > 0 else "stub"}

    async def abuse(self, addr: str) -> list[str] | None:
        d = await self.call("abuse-contact-finder", resource=addr)
        if d is None:
            return None
        return [c for c in d.get("abuse_contacts") or [] if isinstance(c, str)]


# ---------------------------------------------------------------- comparisons ---

def ris_agreement(data_plane: list[int], paths: list[list[int]]) -> dict:
    """Compare the trace's AS path (data plane) with RIS paths (control plane).

    ``agree`` counts RIS paths that contain the data-plane path's ASNs as one
    consecutive run (the trace usually starts below where RIS peers sit, so a
    suffix match is what agreement means), starting from the first data-plane
    ASN that appears in any RIS path (``compared_from``). When none agrees,
    ``differs_at`` is the first data-plane ASN whose next hop no RIS path shows.
    """
    dp = [a for a in data_plane if a]
    out = {"agree": 0, "total": len(paths), "differs_at": None, "origin_asns": sorted({p[-1] for p in paths if p})}
    if not dp or not paths:
        return out
    # The trace starts in the user's own access network, which RIS peers do
    # not carry in their paths (they peer further upstream). Compare from the
    # first AS that RIS sees at all; otherwise every home trace "differs" at
    # its own ISP.
    # Only while two or more ASNs remain: trimmed to the origin AS alone, any
    # path "agrees", which would hide a trace that left through a different
    # transit network than BGP announces.
    seen = {a for p in paths for a in p}
    while len(dp) > 2 and dp[0] not in seen:
        dp = dp[1:]
    out["compared_from"] = dp[0]

    def contains(path):
        n = len(dp)
        return any(path[i:i + n] == dp for i in range(len(path) - n + 1))

    out["agree"] = sum(1 for p in paths if contains(p))
    if out["agree"] == 0:
        pairs = {(p[i], p[i + 1]) for p in paths for i in range(len(p) - 1)}
        for a, b in zip(dp, dp[1:]):
            if (a, b) not in pairs:
                out["differs_at"] = a
                break
    out["diverge"] = _divergence(dp, [p for p in paths if not contains(p)])
    return out


def _divergence(dp: list[int], others: list[list[int]], top: int = 3) -> list[dict]:
    """Where the RIS paths that do not carry the trace's path leave it.

    Aligned from the origin end (both end at the origin AS): the longest
    shared tail is where they join; the AS before it in the RIS path is the
    other way in. [{"joins_at": 1299, "via": 3356, "instead_of": 64500, "paths": 120}, ...],
    most common first. "via" is None for RIS paths that start at the join
    (the collector peers with that AS directly); "joins_at" is None for paths
    with a different origin AS.
    """
    counts: dict[tuple, int] = {}
    for p in others:
        k = 0
        while k < min(len(dp), len(p)) and dp[-1 - k] == p[-1 - k]:
            k += 1
        if k == 0:
            key = (None, p[-1] if p else None, None)
        else:
            key = (dp[-k], p[-k - 1] if len(p) > k else None, dp[-k - 1] if len(dp) > k else None)
        counts[key] = counts.get(key, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
    return [{"joins_at": j, "via": v, "instead_of": i, "paths": n} for (j, v, i), n in ranked[:top]]


def update_burst(timestamps: list[str], at: _dt.datetime, window_minutes: int = 30,
                 threshold: int = 10) -> int | None:
    """The number of updates within *window_minutes* of *at*, if it is a burst."""
    near = 0
    for ts in timestamps or []:
        try:
            t = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=_dt.timezone.utc)
        if abs((t - at).total_seconds()) <= window_minutes * 60:
            near += 1
    return near if near >= threshold else None


def hourly_bins(timestamps: list[str], end: _dt.datetime, hours: int = 48,
                until: _dt.datetime | None = None) -> list[int | None]:
    """Update counts per hour, oldest first, for the timeline. Hours that end
    after *until* (where RIPEstat's data stops) are None, not 0: not yet
    known is not the same as quiet."""
    bins: list[int | None] = [0] * hours
    for ts in timestamps or []:
        try:
            t = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=_dt.timezone.utc)
        k = int((end - t).total_seconds() // 3600)
        if 0 <= k < hours and bins[hours - 1 - k] is not None:
            bins[hours - 1 - k] += 1
    if until is not None and until < end:
        for i in range(hours):
            # bin i covers (end - (hours - i) h, end - (hours - 1 - i) h]
            bin_start = end - _dt.timedelta(hours=hours - i)
            if bin_start >= until:
                bins[i] = None
    return bins
