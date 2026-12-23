"""The decision itself: nothing gets signed unless every check passes."""
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account
from eth_utils import keccak

from guard.browser import Observed
from guard.guard import Guard
from guard.original import approve
from guard.transaction import ZERO, ether, message_hash, parse, typed_message
from guard.vault import FolderVault
from lab.attacks import DAILY, ORIGIN, RULES, THIEF, WALLET
from lab.run import CLEAN, fill_vault

SIGNER = Account.create()
FILES = {"/" + p.name: p.read_bytes() for p in CLEAN.iterdir()}


def plain_transfer(**changes):
    return {"to": DAILY, "value": str(10**18), "data": "0x", "operation": "0", "safeTxGas": "0", "baseGas": "0",
            "gasPrice": "0", "gasToken": ZERO, "refundReceiver": ZERO, "nonce": "1", **changes}


def clean_page(**screen):
    return Observed(ORIGIN, list(FILES.items()), [("/wallet.js", FILES["/wallet.js"].decode())], [],
                    {"recipient": DAILY, "amount": "1 ETH", **screen})


@pytest.fixture
def guard(tmp_path):
    return Guard(FolderVault(tmp_path), fill_vault(tmp_path), SIGNER)


def test_clean_transfer_gets_a_valid_signature(guard):
    report = guard.decide(plain_transfer(), clean_page())
    assert report["released"]
    message = typed_message(parse(plain_transfer()), RULES)
    assert Account.recover_message(message, signature=report["signature"]) == SIGNER.address


def test_hash_matches_the_safe_contract_formula():
    """Recomputed by hand from the constants in Safe's published contract."""
    number = lambda value: int(value).to_bytes(32, "big")
    address = lambda value: number(int(value, 16))
    tx = parse(plain_transfer(data="0x1234", nonce="7"))
    struct = keccak(bytes.fromhex("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8")
                    + address(tx["to"]) + number(tx["value"]) + keccak(b"\x12\x34") + number(0) * 4
                    + address(ZERO) * 2 + number(7))
    domain = keccak(bytes.fromhex("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218")
                    + number(RULES["chain_id"]) + address(WALLET))
    assert message_hash(typed_message(tx, RULES)) == "0x" + keccak(b"\x19\x01" + domain + struct).hex()


@pytest.mark.parametrize("changes", [
    {"operation": "1"}, {"operation": "2"}, {"data": "0xa9059cbb"}, {"to": THIEF}, {"value": str(501 * 10**18)},
    {"value": str(2 * 10**18)}, {"gasPrice": "1"}, {"baseGas": "1"}, {"gasToken": THIEF}, {"refundReceiver": THIEF},
    {"operation": 0}, {"value": "-1"}, {"value": "1e18"}, {"value": str(2**256)}, {"to": "0x12"}, {"to": None},
    {"data": "0x1"}, {"extra": "1"}])
def test_bad_transactions_are_refused(guard, changes):
    page = clean_page()
    if changes.get("value") == str(501 * 10**18):
        page = clean_page(amount="501 ETH")   # only the limit is wrong
    report = guard.decide(plain_transfer(**changes), page)
    assert not report["released"] and "signature" not in report and report["transaction"]


@pytest.mark.parametrize("request_", [None, [], "text", {}])
def test_nonsense_requests_are_refused(guard, request_):
    assert not guard.decide(request_, clean_page())["released"]


def one_more_file(page): page.files.append(("http://other.example/x.js", b"x"))
def one_changed_letter(page): page.files[[p for p, _ in page.files].index("/wallet.js")] = ("/wallet.js", FILES["/wallet.js"] + b" ")
def changed_style(page): page.files.append(("/wallet.css", b"#recipient { font-size: 0 }"))
def run_time_code(page): page.scripts.append((None, "x()"))
def borrowed_name(page): page.scripts.append(("/wallet.js", "x()"))
def extra_frame(page): page.extras.append("frame")
def wrong_site(page): page.origin = "http://tillkey-wallet.example"
def nothing_seen(page): page.files.clear()
def screen_differs(page): page.screen["recipient"] = THIEF
def screen_empty(page): page.screen.clear()


@pytest.mark.parametrize("change", [one_more_file, one_changed_letter, changed_style, run_time_code, borrowed_name,
                                    extra_frame, wrong_site, nothing_seen, screen_differs, screen_empty])
def test_anything_unexpected_in_the_page_is_refused(guard, change):
    page = copy.deepcopy(clean_page())
    change(page)
    assert not guard.decide(plain_transfer(), page)["released"]


def test_changed_rules_are_refused(guard, tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(manifest.read_text().replace(DAILY, THIEF))
    assert not guard.decide(plain_transfer(to=THIEF), clean_page(recipient=THIEF))["released"]


def test_old_approved_version_cannot_be_put_back(tmp_path):
    reviewer = Ed25519PrivateKey.generate()
    for release in (1, 2):
        approve(CLEAN, tmp_path / str(release), reviewer, release=release, origin=ORIGIN, rules=RULES)
    guard = Guard(FolderVault(tmp_path / "2"), reviewer.public_key(), SIGNER)
    assert guard.decide(plain_transfer(), clean_page())["released"]
    guard.vault = FolderVault(tmp_path / "1")
    assert not guard.decide(plain_transfer(), clean_page())["released"]


def test_missing_original_is_refused(guard, tmp_path):
    guard.vault = FolderVault(tmp_path / "nowhere")
    assert not guard.decide(plain_transfer(), clean_page())["released"]


def test_ether_text():
    assert [ether(n) for n in (0, 1, 10**18, 1234567 * 10**17)] == [
        "0 ETH", "0.000000000000000001 ETH", "1 ETH", "123,456.7 ETH"]
