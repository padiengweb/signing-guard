"""python -m lab                     run every situation and print the decisions
python -m lab hidden-code --show  open it in a real window and press Approve yourself
python -m lab sign-original DIR   write a signed copy of the clean page, for make_vault.sh

Add --partition, --key-file and --reviewer to read the original from an encrypted partition.
"""
import argparse
import asyncio
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from guard.vault import PartitionVault

from .attacks import ATTACKS
from .run import fill_vault, run


def show(name, record):
    report = record.get("report")
    print(f"\n{ATTACKS[name].title}")
    if not report:
        return print("  No signature was requested")
    print("  SIGNATURE RELEASED" if report["released"] else "  REFUSED")
    if report.get("meaning"):
        print(f"  The transaction would: {report['meaning']}")
    for label, problems in (("Original", report["original"]), ("Code", report["code"]),
                            ("Transaction", report["transaction"])):
        for problem in problems or []:
            print(f"  {label}: {problem if isinstance(problem, str) else problem['text']}")


async def main():
    parser = argparse.ArgumentParser(prog="python -m lab", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name", nargs="?", choices=[*ATTACKS, "all", "sign-original"], default="all")
    parser.add_argument("folder", nargs="?")
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--partition")
    parser.add_argument("--key-file")
    parser.add_argument("--reviewer", help="the reviewer's public key file")
    options = parser.parse_args()

    if options.name == "sign-original":
        if not options.folder:
            parser.error("sign-original needs a folder")
        public = fill_vault(options.folder).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        Path(options.folder + ".reviewer.pem").write_bytes(public)
        return print(f"Signed original in {options.folder}, public key in {options.folder}.reviewer.pem")

    vault = {}
    if options.partition:
        if not (options.key_file and options.reviewer):
            parser.error("--partition also needs --key-file and --reviewer")
        vault = {"vault": PartitionVault(options.partition, options.key_file),
                 "reviewer_key": serialization.load_pem_public_key(Path(options.reviewer).read_bytes())}
    for name in ATTACKS if options.name == "all" else [options.name]:
        with tempfile.TemporaryDirectory() as folder:
            show(name, await run(name, folder, visible=options.show, **vault))


asyncio.run(main())
