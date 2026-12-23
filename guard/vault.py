"""Where the trusted original is kept.

PartitionVault is the real one: a separate partition encrypted with LUKS2. It stays
locked, and is opened read-only for the moment it takes to read the original.
FolderVault is a plain folder, for trying the project without Linux admin rights.
"""
import contextlib
import subprocess
import tempfile
from pathlib import Path

from .original import OriginalError, load


class FolderVault:
    def __init__(self, folder):
        self.folder = Path(folder)

    def read(self, public_key, minimum_release=1):
        return load(self.folder, public_key, minimum_release)


class PartitionVault:
    NAME = "signing-guard-original"

    def __init__(self, partition, key_file):
        self.partition, self.key_file = str(partition), str(key_file)

    def read(self, public_key, minimum_release=1):
        with self._unlocked() as folder:
            return load(folder, public_key, minimum_release)

    @contextlib.contextmanager
    def _unlocked(self):
        with tempfile.TemporaryDirectory() as folder:
            opened = mounted = False
            try:
                _run("cryptsetup", "open", "--readonly", "--key-file", self.key_file, self.partition, self.NAME)
                opened = True
                _run("mount", "-o", "ro,nosuid,nodev,noexec", f"/dev/mapper/{self.NAME}", folder)
                mounted = True
                yield folder
            finally:
                if mounted:
                    _run("umount", folder)
                if opened:
                    _run("cryptsetup", "close", self.NAME)


def _run(*command):
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise OriginalError(f"The encrypted partition cannot be opened: {command[0]}: {result.stderr.strip()}")
