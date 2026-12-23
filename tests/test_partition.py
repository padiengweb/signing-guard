"""The encrypted partition, for real: a disk with a partition table and LUKS2.

Needs Linux admin rights and dm-crypt. scripts/partition_test_vm.sh runs it in a VM.
"""
import os
import subprocess
from pathlib import Path

import pytest

from guard.guard import Guard
from guard.original import OriginalError
from guard.vault import PartitionVault
from lab.disk import SETUP, encrypted_partition, sh
from lab.run import CLEAN, fill_vault

from .test_guard import SIGNER, clean_page, plain_transfer

MAPPED = Path("/dev/mapper") / PartitionVault.NAME
pytestmark = pytest.mark.skipif(os.geteuid() != 0 or not Path("/dev/mapper/control").exists(),
                                reason="needs admin rights and disk encryption")


@pytest.fixture
def disk(tmp_path):
    reviewer_key = fill_vault(tmp_path / "original")
    with encrypted_partition(tmp_path, tmp_path / "original") as (partition, key):
        yield partition, key, reviewer_key


def test_original_is_read_and_the_partition_is_locked_again(disk):
    partition, key, reviewer_key = disk
    original = PartitionVault(partition, key).read(reviewer_key)
    assert original.files["/wallet.js"] == (CLEAN / "wallet.js").read_bytes()
    assert not MAPPED.exists()
    assert "crypto_LUKS" in sh("blkid", "-p", partition)


def test_nothing_readable_on_the_locked_partition(disk):
    raw = Path(disk[0]).read_bytes()
    assert b"LUKS" in raw
    assert b"buildTransaction" not in raw and b"Larkfield" not in raw


def test_opened_read_only(disk):
    with PartitionVault(*disk[:2])._unlocked() as folder:
        with pytest.raises(OSError, match="Read-only"):
            Path(folder, "manifest.json").write_text("{}")
    assert not MAPPED.exists()


def test_wrong_key(disk, tmp_path):
    wrong = tmp_path / "wrong.key"
    wrong.write_bytes(os.urandom(64))
    with pytest.raises(OriginalError, match="cannot be opened"):
        PartitionVault(disk[0], wrong).read(disk[2])


def test_someone_with_the_key_changes_the_original(disk, tmp_path):
    """Encryption does not help here. The reviewer's signature does."""
    partition, key, reviewer_key = disk
    sh("cryptsetup", "open", "--key-file", str(key), partition, "attacker")
    folder = tmp_path / "attacker"
    folder.mkdir()
    sh("mount", "/dev/mapper/attacker", str(folder))
    (folder / "files/wallet.js").write_text("steal()")
    sh("umount", str(folder))
    sh("cryptsetup", "close", "attacker")
    report = Guard(PartitionVault(partition, key), reviewer_key, SIGNER).decide(plain_transfer(), clean_page())
    assert not report["released"] and "changed" in report["original"][0]


def test_someone_without_the_key_overwrites_the_partition(disk):
    partition, key, reviewer_key = disk
    size = int(sh("blockdev", "--getsize64", partition))
    with open(partition, "r+b") as raw:   # everything after the LUKS header
        raw.seek(16 * 2**20)
        raw.write(os.urandom(size - 16 * 2**20))
        raw.flush()
        os.fsync(raw.fileno())
    report = Guard(PartitionVault(partition, key), reviewer_key, SIGNER).decide(plain_transfer(), clean_page())
    assert not report["released"] and report["original"]
    assert not MAPPED.exists()


def test_signature_released_with_the_partition(disk):
    report = Guard(PartitionVault(*disk[:2]), disk[2], SIGNER).decide(plain_transfer(), clean_page())
    assert report["released"]


def test_setup_will_not_erase_a_used_partition(disk, tmp_path):
    result = subprocess.run([SETUP, disk[0], disk[1], tmp_path / "original"],
                            capture_output=True, text=True)
    assert result.returncode and "Refusing" in result.stderr
