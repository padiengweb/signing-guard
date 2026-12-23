"""Check 2: does the transaction do what the screen says, and is that allowed?

Uses the transaction format of Safe multi-signature wallets, the kind Bybit used.
"""
import re
from decimal import Decimal

from eth_account.messages import encode_typed_data
from eth_utils import keccak, to_checksum_address

ZERO = "0x" + "0" * 40
ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
FIELDS = [("to", "address"), ("value", "uint256"), ("data", "bytes"), ("operation", "uint8"),
          ("safeTxGas", "uint256"), ("baseGas", "uint256"), ("gasPrice", "uint256"),
          ("gasToken", "address"), ("refundReceiver", "address"), ("nonce", "uint256")]


class BadRequest(Exception):
    """The page sent something that is not a well-formed transaction."""


def parse(request):
    """Accept exactly the expected fields, in exactly the expected form."""
    if not isinstance(request, dict) or set(request) != {name for name, _ in FIELDS}:
        raise BadRequest("The request does not have exactly the expected fields")
    transaction = {}
    for name, kind in FIELDS:
        value = request[name]
        if kind == "address":
            good = isinstance(value, str) and ADDRESS.fullmatch(value)
            transaction[name] = to_checksum_address(value) if good else None
        elif kind == "bytes":
            good = isinstance(value, str) and re.fullmatch(r"0x([0-9a-fA-F]{2})*", value)
            transaction[name] = value.lower() if good else None
        else:
            good = isinstance(value, str) and re.fullmatch(r"[0-9]{1,78}", value)
            transaction[name] = int(value) if good and int(value) < 2 ** int(kind[4:]) else None
        if transaction[name] is None:
            raise BadRequest(f"The request has a bad value for {name}")
    return transaction


def ether(wei):
    return f"{Decimal(wei) / 10**18:,.18f}".rstrip("0").rstrip(".") + " ETH"


def describe(transaction, rules):
    """Say in plain words what a signature would do."""
    who = rules["recipients"].get(transaction["to"], "an unknown address")
    if transaction["operation"] == 1:
        return f"Hand control of the wallet to code at {transaction['to']}"
    if transaction["operation"] != 0:
        return "Do something this guard does not recognise"
    text = f"Send {ether(transaction['value'])} to {who} ({transaction['to']})"
    return text + (" and run a command there" if transaction["data"] != "0x" else "")


def check_transaction(transaction, screen, rules):
    """Return a list of problems. Only a plain, approved transfer has none."""
    problems = []
    if transaction["operation"] != 0:
        problems.append("It lets outside code take control of the wallet (a delegatecall)")
    if transaction["data"] != "0x":
        problems.append("It carries a hidden command. A plain transfer carries none")
    if transaction["to"] not in rules["recipients"]:
        problems.append(f"{transaction['to']} is not an approved recipient")
    if transaction["value"] > int(rules["limit_wei"]):
        problems.append(f"{ether(transaction['value'])} is over the {ether(int(rules['limit_wei']))} limit")
    if (transaction["baseGas"], transaction["gasPrice"], transaction["gasToken"],
            transaction["refundReceiver"]) != (0, 0, ZERO, ZERO):
        problems.append("It pays a fee refund, which can be used to drain money")
    if screen.get("recipient") != transaction["to"]:
        problems.append(f"The screen shows recipient {screen.get('recipient', 'nothing')}")
    if screen.get("amount") != ether(transaction["value"]):
        problems.append(f"The screen shows {screen.get('amount', 'no amount')}, "
                        f"the transaction says {ether(transaction['value'])}")
    return problems


def typed_message(transaction, rules):
    """What gets signed. The wallet address and network come from the signed rules, not the page."""
    return encode_typed_data(full_message={
        "types": {"EIP712Domain": [{"name": "chainId", "type": "uint256"},
                                   {"name": "verifyingContract", "type": "address"}],
                  "SafeTx": [{"name": name, "type": kind} for name, kind in FIELDS]},
        "primaryType": "SafeTx",
        "domain": {"chainId": rules["chain_id"], "verifyingContract": rules["wallet"]},
        "message": {**transaction, "data": bytes.fromhex(transaction["data"][2:])}})


def message_hash(message):
    return "0x" + keccak(b"\x19" + message.version + message.header + message.body).hex()
