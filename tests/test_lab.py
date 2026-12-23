"""Every lab situation, in a real browser."""
import asyncio

import pytest

from lab.attacks import ATTACKS
from lab.run import CLEAN, run


@pytest.mark.parametrize("name", ATTACKS)
def test_lab(name, tmp_path):
    record = asyncio.run(run(name, tmp_path))
    report = record["report"]
    assert report["released"] == ATTACKS[name].expected
    if name in ("hidden-code", "one-target", "self-erasing"):
        assert report["code"] and report["transaction"]    # either check alone would have stopped it
    if name == "changed-address":
        assert not report["code"] and report["transaction"]
    if name == "harmless-update":
        assert report["code"] and not report["transaction"]
    if name == "one-target":
        assert record["file_seen_by_a_checker"] == (CLEAN / "wallet.js").read_bytes()
