"""Record lab runs for the demo page.

    python scripts/record.py FOLDER unguarded              all situations with the guard off
    python scripts/record.py FOLDER guarded [names...]     guard on, original on an encrypted partition
"""
import asyncio
import base64
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from guard.original import sha256  # noqa: E402
from guard.vault import PartitionVault  # noqa: E402
from lab.attacks import ATTACKS, outcome  # noqa: E402
from lab.disk import encrypted_partition  # noqa: E402
from lab.run import fill_vault, run  # noqa: E402


async def record(name, guarded):
    with tempfile.TemporaryDirectory() as folder:
        if guarded:
            key = fill_vault(folder + "/original", ATTACKS[name])
            with encrypted_partition(folder, folder + "/original") as (partition, key_file):
                result = await run(name, folder, vault=PartitionVault(partition, key_file), reviewer_key=key)
        else:
            result = await run(name, folder + "/original", guarded=False)
    observed = result["observed"]
    return {
        "screen": observed.screen, "request": result["request"], "outcome": outcome(result["request"]),
        "before": base64.b64encode(result["screen_before"]).decode(),
        "after": base64.b64encode(result["screen_after"]).decode(),
        "browser_hash": sha256(dict(observed.files)["/wallet.js"]),
        "checker_hash": sha256(result["file_seen_by_a_checker"]),
        **({"report": result["report"]} if guarded else {}),
    }


async def main():
    folder, mode, names = Path(sys.argv[1]), sys.argv[2], sys.argv[3:] or list(ATTACKS)
    for name in names:
        data = await record(name, mode == "guarded")
        (folder / f"{name}.{mode}.json").write_text(json.dumps(data))
        print(name, mode, "done", flush=True)


asyncio.run(main())
