"""The trusted original: the approved wallet page, its rules, and a signature over both.

Encryption keeps the original private. It does not prove that nobody changed it,
so a reviewer also signs it, with a key that is never stored on the guard's computer.
"""
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class OriginalError(Exception):
    """The trusted original is missing, altered or out of date."""


@dataclass
class Original:
    release: int    # goes up by one with each approved version
    origin: str     # the only site the page may come from
    files: dict     # path -> contents
    rules: dict     # what a transaction may do


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def approve(source, target, private_key, *, release, origin, rules):
    """Reviewer's step: copy the reviewed page into the vault and sign it."""
    source, target = Path(source), Path(target)
    files = {"/" + p.relative_to(source).as_posix(): p.read_bytes()
             for p in sorted(source.rglob("*")) if p.is_file()}
    manifest = json.dumps({"release": release, "origin": origin, "rules": rules,
                           "files": {path: sha256(data) for path, data in files.items()}},
                          indent=1, sort_keys=True).encode()
    for path, data in files.items():
        copy = target / "files" / path.lstrip("/")
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(data)
    (target / "manifest.json").write_bytes(manifest)
    (target / "manifest.sig").write_bytes(private_key.sign(manifest))


def load(folder, public_key: Ed25519PublicKey, minimum_release=1):
    """Read the original and prove it is the one the reviewer signed."""
    folder = Path(folder)
    try:
        manifest = (folder / "manifest.json").read_bytes()
        public_key.verify((folder / "manifest.sig").read_bytes(), manifest)
    except InvalidSignature:
        raise OriginalError("The trusted original was changed: the reviewer's signature does not match") from None
    except OSError as error:
        raise OriginalError(f"The trusted original cannot be read: {error}") from None
    fields = json.loads(manifest)
    if fields["release"] < minimum_release:
        raise OriginalError(f"The trusted original is an old version ({fields['release']}, "
                            f"already used {minimum_release})")
    files = {}
    for path, expected in fields["files"].items():
        try:
            files[path] = (folder / "files" / path.lstrip("/")).read_bytes()
        except OSError as error:
            raise OriginalError(f"The trusted original cannot be read: {error}") from None
        if sha256(files[path]) != expected:
            raise OriginalError(f"The trusted original was changed: {path}")
    return Original(fields["release"], fields["origin"], files, fields["rules"])
