"""A practice disk: an image file with two partitions, the second one encrypted."""
import os
import subprocess
from contextlib import contextmanager
from pathlib import Path

SETUP = Path(__file__).parent.parent / "scripts/make_vault.sh"


def sh(*command):
    return subprocess.run([str(part) for part in command], check=True, capture_output=True, text=True).stdout.strip()


@contextmanager
def encrypted_partition(folder, original):
    """Yields (partition, key file). Needs Linux admin rights and dm-crypt."""
    image, key = Path(folder, "disk.img"), Path(folder, "vault.key")
    image.touch()
    os.truncate(image, 64 * 2**20)
    sh("sgdisk", "-n", "1:0:+8M", "-n", "2:0:0", image)
    loop = sh("losetup", "-fP", "--show", image)
    try:
        # A quick password hash is fine here: the key is 64 random bytes, not a password.
        os.environ["VAULT_FORMAT_OPTIONS"] = "--pbkdf pbkdf2 --pbkdf-force-iterations 1000"
        sh(SETUP, loop + "p2", key, original)
        yield loop + "p2", key
    finally:
        sh("losetup", "-d", loop)
