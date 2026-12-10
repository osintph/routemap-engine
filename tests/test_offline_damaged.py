"""
A damaged DB-IP file never fails a lookup (maxminddb 3.3.0).

maxminddb 3.3.0 raises InvalidDatabaseError, a RuntimeError, for damage it
used to answer with a wrong value or None: a record or pointer past the end of
the data section, a search tree overlapping the metadata, a map key that is not
a string. The offline readers caught only ValueError, so such a file would have
raised out of an ASN lookup. Losing a source never fails a trace: every offline
lookup answers None for every read error the reader raises.
"""
import pytest

maxminddb = pytest.importorskip("maxminddb")

from routemap_engine import offline  # noqa: E402

ERRORS = [ValueError("bad address"), maxminddb.errors.InvalidDatabaseError("damaged search tree")]


class BrokenReader:
    def __init__(self, error):
        self.error = error

    def get(self, addr):
        raise self.error

    def get_with_prefix_len(self, addr):
        raise self.error


def _asn(error):
    db = offline.OfflineAsn.__new__(offline.OfflineAsn)
    db._db, db.path, db.build_epoch = BrokenReader(error), "damaged", 0
    return db


def _city(error):
    db = offline.OfflineCity.__new__(offline.OfflineCity)
    db._db, db.path, db.build_epoch, db.database_type = BrokenReader(error), "damaged", 0, "DBIP-City-Lite"
    return db


@pytest.mark.parametrize("error", ERRORS, ids=lambda e: type(e).__name__)
def test_an_asn_lookup_on_a_damaged_file_answers_none(error):
    assert _asn(error).lookup("193.99.144.80") is None


@pytest.mark.parametrize("error", ERRORS, ids=lambda e: type(e).__name__)
def test_a_city_lookup_on_a_damaged_file_answers_none(error):
    assert _city(error).lookup_one("193.99.144.80") is None
