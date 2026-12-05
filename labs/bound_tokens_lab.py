#!/usr/bin/env python3
"""Module 7 lab: sender-constrained tokens, mTLS and DPoP.

Modules 4 and 5 ended with the same unblocked row: a stolen, current,
genuine token still works. This is that row.

Part A is the bearer baseline. Part B binds the token to a key the client
holds, at the application layer, with DPoP. Part C binds it to a client
certificate, at the transport layer, with mutual TLS. Part D is the honest
limit: neither one helps once the attacker has the key as well, and neither
one notices a withdrawn grant. Part E is two clients sharing one jti store,
keyed by jti alone and then by key thumbprint and jti. Part F is the proof
format itself: an ES256 signature in a JWS is r and s, 32 bytes each, not the
DER form the cryptography package produces, and the checks RFC 9449 section
4.3 lists beyond the signature.

The TLS layer is simulated. A real resource server takes the client
certificate from its TLS implementation, as RFC 8705 section 3 requires;
here the certificate is passed to the handler directly. Everything else,
including the certificate, its DER encoding, the thumbprints and every
signature, is real.

This lab needs one package:
    python3 -m pip install cryptography==50.0.1
Inside an activated virtual environment the command is python, not py -3.

Exit codes: 0 all checks matched, 1 a check did not match, 2 the package is
missing so nothing ran.
"""
import base64
import datetime
import hashlib
import json
import secrets
import sys
import urllib.parse

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature)
    from cryptography.x509.oid import NameOID
except ImportError:
    print("This lab needs the cryptography package, because Python has no")
    print("asymmetric cryptography in its standard library.")
    print()
    print("    python3 -m pip install cryptography==50.0.1")
    print()
    print("Modules 1, 2 and 4 still need nothing beyond Python 3.")
    sys.exit(2)

NOW = 1790000000
ISSUER = "https://auth.hotel.example"
AUDIENCE = "https://api.hotel.example"
TARGET = "https://api.hotel.example/balance"


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode(header, payload, sign):
    part = lambda o: b64(json.dumps(o, separators=(",", ":"), sort_keys=True).encode())
    body = (part(header) + "." + part(payload)).encode("ascii")
    return body.decode("ascii") + "." + b64(sign(body))


def header_of(token):
    return json.loads(unb64(token.split(".")[0]))


def claims_of(token):
    return json.loads(unb64(token.split(".")[1]))


def ec_jwk(public_key):
    numbers = public_key.public_numbers()
    return {"crv": "P-256", "kty": "EC",
            "x": b64(numbers.x.to_bytes(32, "big")),
            "y": b64(numbers.y.to_bytes(32, "big"))}


def jkt(jwk):
    """RFC 9449 section 6.1: base64url of the RFC 7638 JWK SHA-256 thumbprint."""
    canonical = json.dumps({k: jwk[k] for k in sorted(("crv", "kty", "x", "y"))},
                           separators=(",", ":"), sort_keys=True)
    return b64(hashlib.sha256(canonical.encode("ascii")).digest())


def ath(token):
    """RFC 9449 section 4.2: base64url of the SHA-256 of the ASCII access token."""
    return b64(hashlib.sha256(token.encode("ascii")).digest())


def x5t_s256(certificate):
    """RFC 8705 section 3.1: base64url SHA-256 of the DER encoding, unpadded."""
    der = certificate.public_bytes(serialization.Encoding.DER)
    return b64(hashlib.sha256(der).digest())


def self_signed(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    certificate = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name)
                   .public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(start)
                   .not_valid_after(start + datetime.timedelta(days=365))
                   .sign(key, hashes.SHA256()))
    return key, certificate


def issue(signing_key, confirmation=None):
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "app-exampleair",
              "client_id": "app-exampleair", "iat": NOW - 30, "exp": NOW + 3600,
              "jti": "tok-0001"}
    if confirmation:
        claims["cnf"] = confirmation
    return encode({"alg": "RS256", "typ": "at+jwt", "kid": "hotel-a"}, claims,
                  lambda body: signing_key.sign(body, padding.PKCS1v15(), hashes.SHA256()))


def es256(key, body):
    """RFC 7518 section 3.4: an ES256 JWS signature is R then S, 32 bytes each.
    The cryptography package returns DER, so convert it."""
    r, s = decode_dss_signature(key.sign(body, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def es256_verify(public_key, signature, body):
    """The reverse: 64 bytes of R and S, back to DER for the cryptography package.
    Anything that is not exactly 64 bytes is not an ES256 JWS signature."""
    if len(signature) != 64:
        raise ValueError("not an ES256 JWS signature")
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"),
                               int.from_bytes(signature[32:], "big"))
    public_key.verify(der, body, ec.ECDSA(hashes.SHA256()))


def make_proof(key, method, url, token=None, jti=None, iat=NOW, typ="dpop+jwt", bind_ath=True,
               alg="ES256", omit=(), private_jwk=False, der=False):
    # RFC 9449 section 4.2: at least 96 bits of pseudorandom data, so no other
    # proof will carry the same jti. token_urlsafe(12) is 96 bits.
    if jti is None:
        jti = secrets.token_urlsafe(12)
    jwk = ec_jwk(key.public_key())
    if private_jwk:
        jwk["d"] = b64(key.private_numbers().private_value.to_bytes(32, "big"))
    header = {"alg": alg, "typ": typ, "jwk": jwk}
    payload = {"jti": jti, "htm": method, "htu": url, "iat": iat}
    if token is not None and bind_ath:
        payload["ath"] = ath(token)
    for claim in omit:
        payload.pop(claim)
    if der:     # the DER form this lab signed with before; no other JWS library accepts it
        return encode(header, payload, lambda body: key.sign(body, ec.ECDSA(hashes.SHA256())))
    return encode(header, payload, lambda body: es256(key, body))


def without_query(url):
    """RFC 9449 section 4.3: htu is compared ignoring query and fragment."""
    parts = urllib.parse.urlsplit(url)
    return (parts.scheme.lower(), parts.netloc.lower(), parts.path)


class ResourceServer:
    """Validates the token, then a jkt or x5t#S256 binding if the token declares one.

    scope_proofs  record each proof jti with the key thumbprint that signed it
    """

    proof_window = 60

    def __init__(self, issuer_public_key, scope_proofs=True):
        self.issuer_public_key = issuer_public_key
        self.scope_proofs = scope_proofs
        self.seen_proofs = set()
        self.revoked = set()

    def _token_ok(self, token):
        head, body, signature = token.split(".")
        try:
            self.issuer_public_key.verify(unb64(signature), (head + "." + body).encode("ascii"),
                                          padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            return "reject: signature check failed"
        claims = claims_of(token)
        if claims["aud"] != AUDIENCE or claims["iss"] != ISSUER:
            return "reject: issuer or audience mismatch"
        if NOW >= claims["exp"]:           # RFC 7519 4.1.4: must be before exp
            return "reject: expired"
        return None

    def call(self, token, method="GET", url=TARGET, proof=None, certificate=None,
             consult_revocation=False):
        failure = self._token_ok(token)
        if failure:
            return failure
        claims = claims_of(token)
        confirmation = claims.get("cnf", {})

        if consult_revocation and claims["jti"] in self.revoked:
            return "reject: token not active"
        if "jkt" in confirmation:
            return self._check_dpop(token, confirmation, method, url, proof)
        if "x5t#S256" in confirmation:
            return self._check_mtls(confirmation, certificate)
        return "accept"

    def _check_dpop(self, token, confirmation, method, url, proof):
        # RFC 9449 section 7.1: a proof must be present, valid, and its key must
        # match the key the access token is bound to.
        if proof is None:
            return "reject: DPoP proof required"
        header = header_of(proof)
        if header.get("typ") != "dpop+jwt":
            return "reject: proof typ not dpop+jwt"
        # This server accepts one algorithm. Taking alg from the proof and
        # trusting it is the algorithm confusion of module 5.
        if header.get("alg") != "ES256":
            return "reject: proof alg not ES256"
        jwk = header.get("jwk") or {}
        if "d" in jwk:      # section 4.3: the jwk must not contain a private key
            return "reject: proof jwk holds a private key"
        head, body, signature = proof.split(".")
        try:
            numbers = ec.EllipticCurvePublicNumbers(
                int.from_bytes(unb64(jwk["x"]), "big"),
                int.from_bytes(unb64(jwk["y"]), "big"), ec.SECP256R1())
            es256_verify(numbers.public_key(), unb64(signature), (head + "." + body).encode("ascii"))
        except Exception:
            return "reject: proof signature check failed"
        if jkt(jwk) != confirmation["jkt"]:
            return "reject: proof key not bound to token"
        claims = claims_of(proof)
        if any(name not in claims for name in ("jti", "htm", "htu", "iat")):
            return "reject: proof claim missing"
        if claims.get("htm") != method:
            return "reject: htm mismatch"
        if without_query(claims["htu"]) != without_query(url):
            return "reject: htu mismatch"
        if abs(NOW - claims.get("iat", 0)) > self.proof_window:
            return "reject: proof outside the window"
        if claims.get("ath") != ath(token):
            return "reject: ath mismatch"
        # Clients choose their own jti values. Keyed by key thumbprint as well,
        # one client's jti cannot refuse another client's proof, even when a
        # client ignores section 4.2 and counts.
        slot = (confirmation["jkt"], claims.get("jti")) if self.scope_proofs else claims.get("jti")
        if slot in self.seen_proofs:
            return "reject: proof jti already used"
        self.seen_proofs.add(slot)
        return "accept"

    def _check_mtls(self, confirmation, certificate):
        # RFC 8705 section 3: take the certificate from the TLS layer and
        # verify it matches the one the token is bound to.
        if certificate is None:
            return "reject: no client certificate"
        if x5t_s256(certificate) != confirmation["x5t#S256"]:
            return "reject: certificate does not match"
        return "accept"


RESULTS = []


def check(label, expected, actual):
    RESULTS.append((label, expected, actual))
    print("%2d. %-40s %s" % (len(RESULTS), label, actual))


def main():
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server = ResourceServer(issuer_key.public_key())

    client_key = ec.generate_private_key(ec.SECP256R1())
    attacker_key = ec.generate_private_key(ec.SECP256R1())
    client_tls_key, client_cert = self_signed("app-exampleair")
    attacker_tls_key, attacker_cert = self_signed("attacker")

    print("key source: generated for this run; keys, tokens and proofs never printed")
    print()
    print("Part A: a bearer token, as in modules 4 to 6.")

    bearer = issue(issuer_key)
    check("the real client uses its token", "accept", server.call(bearer))
    check("an attacker replays the stolen token", "accept", server.call(bearer))

    print()
    print("Part B: DPoP, bound to a key at the application layer.")

    dpop_token = issue(issuer_key, {"jkt": jkt(ec_jwk(client_key.public_key()))})
    good_proof = make_proof(client_key, "GET", TARGET, dpop_token)
    check("the real client, with a fresh proof", "accept",
          server.call(dpop_token, proof=good_proof))
    check("stolen token, no proof at all", "reject: DPoP proof required",
          server.call(dpop_token))
    check("stolen token, the attacker's own key", "reject: proof key not bound to token",
          server.call(dpop_token, proof=make_proof(attacker_key, "GET", TARGET, dpop_token)))
    check("stolen token and the captured proof", "reject: proof jti already used",
          server.call(dpop_token, proof=good_proof))
    check("proof made for a different method", "reject: htm mismatch",
          server.call(dpop_token, proof=make_proof(client_key, "POST", TARGET, dpop_token)))
    check("proof made for a different URL", "reject: htu mismatch",
          server.call(dpop_token, proof=make_proof(client_key, "GET", "https://api.hotel.example/transfer", dpop_token)))
    check("proof created outside the window", "reject: proof outside the window",
          server.call(dpop_token, proof=make_proof(client_key, "GET", TARGET, dpop_token, iat=NOW - 600)))
    check("proof not bound to this access token", "reject: ath mismatch",
          server.call(dpop_token, proof=make_proof(client_key, "GET", TARGET, dpop_token, bind_ath=False)))
    check("the real client's next request", "accept",
          server.call(dpop_token, proof=make_proof(client_key, "GET", TARGET, dpop_token)))

    print()
    print("Part C: mutual TLS, bound to a certificate at the transport layer.")

    mtls_token = issue(issuer_key, {"x5t#S256": x5t_s256(client_cert)})
    check("the real client, with its certificate", "accept",
          server.call(mtls_token, certificate=client_cert))
    check("stolen token, no client certificate", "reject: no client certificate",
          server.call(mtls_token))
    check("stolen token, the attacker's certificate", "reject: certificate does not match",
          server.call(mtls_token, certificate=attacker_cert))

    print()
    print("Part D: what binding does not fix.")

    check("the attacker stole the private key too", "accept",
          server.call(dpop_token, proof=make_proof(client_key, "GET", TARGET, dpop_token)))
    server.revoked.add("tok-0001")
    check("bound token after the grant is withdrawn", "accept",
          server.call(mtls_token, certificate=client_cert))

    print()
    print("Part E: two clients, one jti store.")

    rail_key = ec.generate_private_key(ec.SECP256R1())

    def pair(scope):
        shared = ResourceServer(issuer_key.public_key(), scope_proofs=scope)
        air_token = issue(issuer_key, {"jkt": jkt(ec_jwk(client_key.public_key()))})
        rail_token = issue(issuer_key, {"jkt": jkt(ec_jwk(rail_key.public_key()))})
        # Both clients count their jti values, which section 4.2 forbids.
        air = make_proof(client_key, "GET", TARGET, air_token, jti="p-1")
        rail = make_proof(rail_key, "GET", TARGET, rail_token, jti="p-1")
        verdicts = [shared.call(air_token, proof=air), shared.call(rail_token, proof=rail)]
        return shared, verdicts, rail_token, rail

    _, by_jti, _, _ = pair(False)
    check("two keys, jti p-1, keyed by jti alone",
          "['accept', 'reject: proof jti already used']", str(by_jti))
    scoped, by_key, rail_token, rail = pair(True)
    check("the same two, keyed by jkt and jti", "['accept', 'accept']", str(by_key))
    check("  the second client's proof sent again", "reject: proof jti already used",
          scoped.call(rail_token, proof=rail))

    print()
    print("Part F: the proof format, and the checks beyond the signature.")

    fresh = lambda **kw: make_proof(client_key, "GET", TARGET, dpop_token, **kw)
    check("signature length in bytes, r then s", "64",
          str(len(unb64(fresh().split(".")[2]))))
    check("a proof signed in DER, as before", "reject: proof signature check failed",
          server.call(dpop_token, proof=fresh(der=True)))
    check("header alg says RS256", "reject: proof alg not ES256",
          server.call(dpop_token, proof=fresh(alg="RS256")))
    check("jwk carries the private key d", "reject: proof jwk holds a private key",
          server.call(dpop_token, proof=fresh(private_jwk=True)))
    check("no jti in the proof", "reject: proof claim missing",
          server.call(dpop_token, proof=fresh(omit=("jti",))))
    check("request has ?currency=EUR, htu has none", "accept",
          server.call(dpop_token, url=TARGET + "?currency=EUR", proof=fresh()))

    failures = [r for r in RESULTS if r[2] != r[1]]
    print()
    if failures:
        print("%d check(s) did not match the expected outcome:" % len(failures))
        for label, expected, actual in failures:
            print("  %s: expected %s, got %s" % (label, expected, actual))
        return 1
    print("all lab checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
