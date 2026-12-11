"""Makes one leanSphincs key and one signature with the public reference signer (lean-sphincs, evm/sphincs.py).

    python3 -I make_fixture.py <path to lean-sphincs/evm> <output.json>

The message is `hash || 0x00000000`, which is what LeanSphincsAuthenticator hands to the verifier.
"""
import importlib.util
import json
import sys

spec = importlib.util.spec_from_file_location("sphincs", sys.argv[1] + "/sphincs.py")
sphincs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sphincs)

seed = sphincs.keccak256(b"portable account core: a test seed, never a real key")
h = sphincs.keccak256(b"portable account core: a hash for the leanSphincs test")
pk, sk = sphincs.keygen(seed, sphincs.STANDARD)
m = h + bytes(4)
sig = sphincs.sign(sk, m)
assert len(sig) == 5646 and sphincs.verify(pk, m, sig)
assert not sphincs.verify(pk, sphincs.keccak256(b"another hash") + bytes(4), sig)
json.dump(
    {
        "hash": "0x" + h.hex(),
        "pkSeed": "0x" + pk[:18].hex(),
        "pkRoot": "0x" + pk[18:].hex(),
        "signature": "0x" + sig.hex(),
    },
    open(sys.argv[2], "w"),
    indent=2,
)
print("ok", pk.hex())
