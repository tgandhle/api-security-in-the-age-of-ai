"""HMAC request signing lab.

Run:  python3 hmac_lab.py
      python3 hmac_lab.py --key-file path/to/key   (optional)

No key is written in this file. By default a random 32-byte key is generated
for this run only. In production, services read keys from a mounted file or a
credential broker provided by the platform, not from code or config files.
Environment variables are a weaker option because they can leak to child
processes and diagnostics.

The lab compares each verdict, and the final nonce count, with the result it
expects. It exits 1 and lists the mismatches if any differs.
"""
import argparse, hashlib, hmac, secrets, sys

WINDOW_SECONDS = 300  # project baseline: accept timestamps within 5 minutes of server time, either side


def canonical_string(method, host, path, query, ts, nonce, ctype, body):
    body_hash = hashlib.sha256(body).hexdigest()
    return "\n".join([method, host, path, query, str(ts), nonce, ctype, body_hash])


def sign(key, request):
    return hmac.new(key, canonical_string(**request).encode(), hashlib.sha256).hexdigest()


class Verifier:
    """Receiver-side checks, in the order the lesson teaches."""

    def __init__(self, key):
        self.key = key
        self.seen_nonces = {}  # nonce -> timestamp; a shared store in real systems

    def verify(self, request, signature, now):
        if abs(now - request["ts"]) > WINDOW_SECONDS:
            return "reject: outside time window"
        expected = sign(self.key, request)
        # Compare bytes: compare_digest raises on non-ASCII text, and a
        # malformed signature must be a reject, not an error.
        if not isinstance(signature, str) or not hmac.compare_digest(signature.encode(), expected.encode()):
            return "reject: bad signature"
        # Record the nonce only after the signature checks out, so forged
        # requests cannot fill the cache.
        if request["nonce"] in self.seen_nonces:
            return "reject: replayed nonce"
        self.seen_nonces[request["nonce"]] = request["ts"]
        return "accept"


class ExpiringVerifier(Verifier):
    """A nonce store that forgets, as a store with a time to live does.

    keep_from says where the 5 minutes are counted from: "receipt", when
    the nonce was recorded, or "timestamp", the request's own signed time.
    A request stamped 5 minutes ahead of server time stays inside the window
    for 10 minutes after it arrives, so only "timestamp" keeps its nonce for
    as long as the request can be accepted."""

    def __init__(self, key, keep_from):
        super().__init__(key)
        self.keep_from = keep_from
        self.received = {}  # nonce -> server time it was recorded

    def verify(self, request, signature, now):
        for nonce in list(self.seen_nonces):
            start = self.received[nonce] if self.keep_from == "receipt" else self.seen_nonces[nonce]
            if now > start + WINDOW_SECONDS:
                del self.seen_nonces[nonce]
                del self.received[nonce]
        verdict = super().verify(request, signature, now)
        if verdict == "accept":
            self.received[request["nonce"]] = now
        return verdict

class PartnerVerifier:
    """One endpoint for several partners: the key is looked up by keyId, and
    every partner's nonces go into one store, as a store shared by every
    instance does. scope_nonces decides what that store is keyed by."""

    def __init__(self, keys, scope_nonces=True):
        self.keys = keys
        self.scope_nonces = scope_nonces
        self.seen_nonces = {}

    def verify(self, key_id, request, signature, now):
        key = self.keys.get(key_id)
        if key is None:
            return "reject: unknown keyId"
        if abs(now - request["ts"]) > WINDOW_SECONDS:
            return "reject: outside time window"
        expected = sign(key, request)
        if not isinstance(signature, str) or not hmac.compare_digest(signature.encode(), expected.encode()):
            return "reject: bad signature"
        slot = (key_id, request["nonce"]) if self.scope_nonces else request["nonce"]
        if slot in self.seen_nonces:
            return "reject: replayed nonce"
        self.seen_nonces[slot] = request["ts"]
        return "accept"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--key-file", help="read the key from this file instead of generating one")
    args = parser.parse_args()
    if args.key_file:
        with open(args.key_file, "rb") as f:
            key = f.read()
        if len(key) < 32:
            sys.exit("key must be at least 32 bytes for HMAC-SHA256")
        print("key source: file")
    else:
        key = secrets.token_bytes(32)
        print("key source: random, this run only")

    now = 1716307200
    request = dict(method="POST", host="api.hotel.example", path="/v2/transfer", query="",
                   ts=now, nonce="a1b2c3d4-5678", ctype="application/json",
                   body=b'{"linkId":"lnk_7Q2x9","partnerTxnId":"EXA-000042","miles":10000}')
    sig = sign(key, request)

    results = []  # (label, expected, actual), compared at the end

    def attempt(label, req, expected, signature=sig, at=now, verifier=None):
        v = verifier or Verifier(key)
        actual = v.verify(req, signature, at)
        results.append((label, expected, actual))
        print(f"{label:<32} {actual}")

    print()
    print("Part A: integrity. Each attempt uses a fresh verifier.")
    attempt("1. original request", request, "accept")
    attempt("2. one digit changed", {**request, "body": request["body"].replace(b"10000", b"90000")},
            "reject: bad signature")
    attempt("3. spaces added to JSON", {**request, "body": b'{"linkId": "lnk_7Q2x9", "partnerTxnId": "EXA-000042", "miles": 10000}'},
            "reject: bad signature")
    attempt("4. sent to another host", {**request, "host": "staging.hotel.example"}, "reject: bad signature")
    attempt("5. signed with the wrong key", request, "reject: bad signature",
            signature=sign(secrets.token_bytes(32), request))

    print()
    print("Part B: freshness and replay. One verifier sees every attempt.")
    shared = Verifier(key)
    attempt("6. first delivery", request, "accept", verifier=shared)
    attempt("7. exact replay 10s later", request, "reject: replayed nonce", at=now + 10, verifier=shared)
    attempt("8. replay 10 minutes later", request, "reject: outside time window", at=now + 600, verifier=shared)
    forged = {**request, "nonce": "attacker-nonce"}
    attempt("9. new nonce, old signature", forged, "reject: bad signature", verifier=shared)

    # Printed because the check order is not visible in the verdicts above.
    # Move the nonce check above the signature check, below the time window
    # check, and every verdict stays the same, but attempt 9's forged nonce
    # gets recorded and this count becomes 2. That is the only difference in
    # the verdicts and the count, so the count is checked as well.
    print()
    print(f"nonces recorded by the shared verifier: {len(shared.seen_nonces)}")
    results.append(("nonces recorded by the shared verifier", "1", str(len(shared.seen_nonces))))

    # Two partners, a key each, and the same nonce. Each partner chooses its
    # own nonces, so two can match by accident or by design.
    print()
    print("Part C: two partners, one nonce store.")
    rail_key = secrets.token_bytes(32)
    keys = {"examplehotels": key, "examplerail": rail_key}
    rail = {**request, "path": "/v2/fares", "body": b'{"fareId":"FR-1180"}'}

    def partner(label, verifier, key_id, req, expected, at=now):
        actual = verifier.verify(key_id, req, sign(keys[key_id], req), at)
        results.append((label, expected, actual))
        print(f"{label:<32} {actual}")

    by_nonce = PartnerVerifier(keys, scope_nonces=False)
    partner("10. ExampleHotels, nonce only", by_nonce, "examplehotels", request, "accept")
    partner("11. ExampleRail, same nonce", by_nonce, "examplerail", rail, "reject: replayed nonce", at=now + 5)
    by_key = PartnerVerifier(keys, scope_nonces=True)
    partner("12. ExampleHotels, keyId+nonce", by_key, "examplehotels", request, "accept")
    partner("13. ExampleRail, same nonce", by_key, "examplerail", rail, "accept", at=now + 5)
    partner("14. ExampleRail replayed", by_key, "examplerail", rail, "reject: replayed nonce", at=now + 10)

    # A store has to forget eventually. Forget too early and a request that
    # is still inside the window is accepted again.
    print()
    print("Part D: how long to keep a nonce. Each store forgets after 5 minutes.")
    ahead = {**request, "ts": now + WINDOW_SECONDS, "nonce": "e5f6a7b8-9012"}
    ahead_sig = sign(key, ahead)
    by_receipt = ExpiringVerifier(key, keep_from="receipt")
    attempt("15. +5 min, TTL from receipt", ahead, "accept", ahead_sig, verifier=by_receipt)
    attempt("16.   replayed 6 min later", ahead, "accept", ahead_sig, at=now + 360, verifier=by_receipt)
    by_stamp = ExpiringVerifier(key, keep_from="timestamp")
    attempt("17. +5 min, TTL from timestamp", ahead, "accept", ahead_sig, verifier=by_stamp)
    attempt("18.   replayed 6 min later", ahead, "reject: replayed nonce", ahead_sig, at=now + 360, verifier=by_stamp)
    attempt("19.   replayed 11 min later", ahead, "reject: outside time window", ahead_sig, at=now + 660,
            verifier=by_stamp)

    # Nothing more is printed when every result is the expected one.
    failures = [r for r in results if r[2] != r[1]]
    if failures:
        print()
        print(f"{len(failures)} check(s) did not match the expected outcome:")
        for label, expected, actual in failures:
            print(f"  {label}: expected {expected}, got {actual}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
