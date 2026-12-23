"""Holds the signing key and decides whether to use it.

The page can ask for a signature. It cannot reach the key.
"""
from .code_check import check_code
from .original import OriginalError
from .transaction import BadRequest, check_transaction, describe, message_hash, parse, typed_message


class Guard:
    def __init__(self, vault, reviewer_key, signer):
        self.vault, self.reviewer_key, self.signer = vault, reviewer_key, signer
        self.latest_release = 1

    def decide(self, request, observed):
        """Return the decision. It has a signature only if every check passed."""
        report = {"released": False, "original": [], "code": None, "transaction": None}
        try:
            original = self.vault.read(self.reviewer_key, self.latest_release)
        except OriginalError as error:
            report["original"] = [str(error)]
            return report    # with nothing to trust, nothing else is worth checking
        self.latest_release = original.release
        report["code"] = check_code(observed, original)
        try:
            transaction = parse(request)
        except BadRequest as error:
            report["transaction"] = [str(error)]
            return report
        report["meaning"] = describe(transaction, original.rules)
        report["transaction"] = check_transaction(transaction, observed.screen, original.rules)
        if report["code"] or report["transaction"]:
            return report
        # Sign the copy that was checked. Whatever the page does now cannot change it.
        message = typed_message(transaction, original.rules)
        signed = self.signer.sign_message(message)
        report.update(released=True, signature="0x" + signed.signature.hex().removeprefix("0x"), hash=message_hash(message))
        return report
