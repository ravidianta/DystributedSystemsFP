"""Signed account-to-account transfer."""
import json
from dataclasses import dataclass
from functools import lru_cache

from . import crypto


@lru_cache(maxsize=200_000)
def _verify_cached(sender: str, payload: bytes, signature: str) -> bool:
    """ECDSA verification is the most expensive step on every node, and the same
    transaction is checked on arrival and again on execution. The result depends
    only on its inputs, so caching it is safe."""
    return crypto.verify(sender, payload, signature)


@dataclass(frozen=True)
class Transaction:
    sender: str       # public key hex of the payer
    recipient: str    # public key hex of the payee
    amount: int
    nonce: int        # per-account sequence number, starts at 0; prevents replay
    signature: str = ""

    def signing_payload(self) -> bytes:
        """Canonical bytes that get signed (everything except the signature)."""
        body = {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "nonce": self.nonce,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def tx_id(self) -> bytes:
        """Hash of the full transaction, used as the Merkle leaf."""
        cached = self.__dict__.get("_tx_id")
        if cached is None:
            cached = crypto.sha256(self.signing_payload() + bytes.fromhex(self.signature or ""))
            # frozen dataclass: write the cache straight into __dict__
            # (not a field, so it does not affect equality or repr).
            self.__dict__["_tx_id"] = cached
        return cached

    def signed(self, private_key) -> "Transaction":
        sig = crypto.sign(private_key, self.signing_payload())
        return Transaction(self.sender, self.recipient, self.amount, self.nonce, sig)

    def has_valid_signature(self) -> bool:
        return bool(self.signature) and _verify_cached(
            self.sender, self.signing_payload(), self.signature
        )

    def to_dict(self) -> dict:
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "nonce": self.nonce,
            "signature": self.signature,
        }

    @staticmethod
    def from_dict(d: dict) -> "Transaction":
        """Parse a transaction received from the network.

        Strict on types: replicas will feed this untrusted input, and a
        non-hex signature would otherwise crash tx_id() (and with it the
        Merkle root of any block containing it). Raises ValueError.
        """
        try:
            sender, recipient = d["sender"], d["recipient"]
            amount, nonce = d["amount"], d["nonce"]
            signature = d.get("signature", "")
        except (KeyError, TypeError) as e:
            raise ValueError(f"malformed transaction: {e!r}") from e
        if not all(isinstance(x, str) for x in (sender, recipient, signature)):
            raise ValueError("sender, recipient and signature must be strings")
        # bool is a subclass of int in Python, so exclude it explicitly.
        if not all(isinstance(x, int) and not isinstance(x, bool) for x in (amount, nonce)):
            raise ValueError("amount and nonce must be integers")
        bytes.fromhex(signature)  # raises ValueError if not hex
        return Transaction(sender, recipient, amount, nonce, signature)
