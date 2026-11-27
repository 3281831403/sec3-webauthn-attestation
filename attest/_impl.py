"""Attestation review primitives.

The registration endpoint accepts a WebAuthn style attestation object and has
to decide whether the claimed hardware proof can be trusted.  Every structure
is a plain dictionary so the pipeline stays dependency free and deterministic.

The verification rules implemented here are:

* the format declared by the attestation must be one of the known formats and
  must satisfy the per-format statement requirements; unknown formats fail;
* an ``x5c`` chain is validated link by link (issuer/subject binding and the
  signature of every certificate by its direct issuer), intermediate
  certificates have to be CA certificates and the chain has to terminate at
  one of the trusted roots configured by the policy;
* the proof signature only passes when the declared coverage contains every
  authenticator data field and the signature verifies over that complete field
  map together with the client data hash;
* the claimed client data hash has to equal the hash recomputed from the
  supplied client data (challenge binding);
* packed attestation without ``x5c`` is self attestation and only passes when
  the policy sets ``allow_self_attestation`` to the literal value ``True``;
* batch requests share no mutable state so one request can never influence
  another, and verifying the same proof twice yields an identical report.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

_KNOWN_FORMATS = ("android-key", "fido-u2f", "none", "packed", "tpm")
_SIGNED_FORMATS = ("android-key", "fido-u2f", "packed", "tpm")
# Formats whose statement has to carry a non empty x5c chain.
_CHAINED_FORMATS = ("android-key", "fido-u2f", "tpm")
_CERT_FIELDS = ("is_ca", "issuer", "public_key", "serial", "subject")
_AUTH_DATA_FIELDS = (
    "attestedCredentialData",
    "counter",
    "extensions",
    "flags",
    "rpIdHash",
)
_CHECK_NAMES = (
    "format",
    "chain",
    "nonce",
    "rpIdHash",
    "selfAttestation",
    "signature",
    "roots",
)
_COLLECTIONS = (list, tuple, set, frozenset)
_HEX_DIGITS = frozenset("0123456789abcdef")

# Reason fragments are part of the observable contract (the README documents
# this exact chain termination message), so keep them stable.
REASON_CHAIN_NO_ROOT = "chain does not terminate at a trusted root"

_canonical = lambda value: json.dumps(  # noqa: E731
    value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
)
_digest = lambda text: hashlib.sha256(text.encode("utf-8")).hexdigest()  # noqa: E731
_is_hex_digest = (  # noqa: E731
    lambda value: isinstance(value, str)
    and len(value) == 64
    and all(character in _HEX_DIGITS for character in value.lower())
)


def _safe_equal(left, right):
    """Constant time comparison that never raises on unusual values."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _cert_signature_ok(cert, key):
    try:
        expected = _digest(
            str(key)
            + "."
            + _canonical({name: cert.get(name) for name in _CERT_FIELDS})
        )
    except (TypeError, ValueError):
        return False
    return _safe_equal(cert.get("signature"), expected)


def _signature_ok(key, auth_data, fields, client_hash, signature):
    try:
        covered_map = {name: auth_data.get(name) for name in fields}
        expected = _digest(
            str(key)
            + "."
            + _canonical(covered_map)
            + "."
            + str(client_hash)
        )
    except (TypeError, ValueError):
        return False
    return _safe_equal(signature, expected)


def _empty_checks():
    return {name: False for name in _CHECK_NAMES}


def _empty_report():
    return {
        "ok": False,
        "fmt": None,
        "reasons": [],
        "checks": _empty_checks(),
        "credential_id": None,
    }


def _as_non_empty_collection(value):
    """Return a concrete list for a non empty supported collection, else None."""
    if isinstance(value, _COLLECTIONS) and len(value) > 0:
        return list(value)
    return None


def parse_attestation(obj):
    """Validate and normalise one attestation object.

    Raises ``ValueError`` (or ``TypeError`` for plainly wrong containers) when
    the object shape or the format specific requirements are not met.
    """
    if not isinstance(obj, dict):
        raise ValueError("attestation must be a mapping")
    fmt = obj.get("fmt")
    if not isinstance(fmt, str) or not fmt:
        raise ValueError("attestation must name a format")
    if fmt not in _KNOWN_FORMATS:
        raise ValueError("unsupported attestation format: {0!r}".format(fmt))

    att_stmt = obj.get("attStmt")
    if not isinstance(att_stmt, dict):
        raise ValueError("attStmt must be a mapping")
    auth_data = obj.get("authData")
    if not isinstance(auth_data, dict):
        raise ValueError("authData must be a mapping")

    if not _is_hex_digest(auth_data.get("rpIdHash")):
        raise ValueError("authData.rpIdHash must be a sha256 hex digest")
    if not isinstance(auth_data.get("flags"), dict):
        raise ValueError("authData.flags must be a mapping")
    counter = auth_data.get("counter")
    if not isinstance(counter, int) or isinstance(counter, bool) or counter < 0:
        raise ValueError("authData.counter must be a non negative integer")

    credential = auth_data.get("attestedCredentialData")
    if not isinstance(credential, dict):
        raise ValueError("authData.attestedCredentialData must be a mapping")
    credential_id = credential.get("credentialId")
    if not isinstance(credential_id, str) or not credential_id:
        raise ValueError(
            "attestedCredentialData.credentialId must be a non empty string"
        )
    public_key = credential.get("credentialPublicKey")
    if not isinstance(public_key, str) or not public_key:
        raise ValueError(
            "attestedCredentialData.credentialPublicKey must be a non empty string"
        )

    normalised_auth = copy.deepcopy(auth_data)
    normalised_auth.setdefault("extensions", {})

    # The "none" format carries no statement material at all.
    if fmt == "none":
        if att_stmt:
            raise ValueError("none attestation must carry an empty attStmt")
        return {"fmt": fmt, "attStmt": {}, "authData": normalised_auth}

    if not isinstance(att_stmt.get("alg"), int) or isinstance(
        att_stmt.get("alg"), bool
    ):
        raise ValueError("attStmt.alg must be an integer")
    if not _is_hex_digest(att_stmt.get("sig")):
        raise ValueError("attStmt.sig must be a sha256 hex digest")
    if not _is_hex_digest(att_stmt.get("clientDataHash")):
        raise ValueError("attStmt.clientDataHash must be a sha256 hex digest")

    covered = att_stmt.get("covered")
    if (
        not isinstance(covered, list)
        or not covered
        or any(not isinstance(name, str) for name in covered)
    ):
        raise ValueError(
            "attStmt.covered must be a non empty list of field names"
        )

    x5c = att_stmt.get("x5c")
    if x5c is not None:
        if (
            not isinstance(x5c, list)
            or not x5c
            or any(not isinstance(cert, dict) for cert in x5c)
        ):
            raise ValueError(
                "attStmt.x5c must be a non empty list of certificates"
            )

    if fmt in _CHAINED_FORMATS and not x5c:
        raise ValueError(
            "{0} attestation must carry a non empty x5c chain".format(fmt)
        )

    return {
        "fmt": fmt,
        "attStmt": copy.deepcopy(att_stmt),
        "authData": normalised_auth,
    }


def check_fmt(fmt, policy):
    """Return True when the policy explicitly and exactly allows the format."""
    if not isinstance(fmt, str) or not isinstance(policy, dict):
        return False
    allowed = policy.get("allowed_formats")
    if not isinstance(allowed, _COLLECTIONS) or len(allowed) == 0:
        return False
    return fmt in allowed


def _root_candidates(certificate, roots):
    """Trusted roots whose subject matches the certificate's issuer name."""
    issuer = certificate.get("issuer")
    return [
        root
        for root in roots
        if isinstance(root, dict) and root.get("subject") == issuer
    ]


def verify_chain(chain, roots):
    """Validate a leaf first certificate chain up to a trusted root.

    Returns a list of human readable problems; an empty list means the chain
    is complete and every relationship and signature verifies.
    """
    if not isinstance(chain, (list, tuple)) or len(chain) == 0:
        return ["empty certificate chain"]
    trusted = _as_non_empty_collection(roots)
    if trusted is None:
        return ["no trusted roots configured"]

    for certificate in chain:
        if not isinstance(certificate, dict):
            return ["malformed certificate"]

    issues = []
    last = len(chain) - 1

    for index, certificate in enumerate(chain):
        if index < last:
            issuer_cert = chain[index + 1]
            # Issuer/subject binding has to line up before the signature means
            # anything; report the broken relationship instead of verifying
            # against an unrelated key.
            if certificate.get("issuer") != issuer_cert.get("subject"):
                issues.append("issuer mismatch at index {0}".format(index))
                continue
            if not _cert_signature_ok(certificate, issuer_cert.get("public_key")):
                issues.append("bad signature at index {0}".format(index))
        else:
            # The final chain certificate has to be issued by a configured
            # trusted root.  Match by name, then prove the relationship with
            # the trusted root's public key.
            candidates = _root_candidates(certificate, trusted)
            if not candidates:
                issues.append(REASON_CHAIN_NO_ROOT)
            elif not any(
                _cert_signature_ok(certificate, root.get("public_key"))
                for root in candidates
            ):
                issues.append("bad signature at index {0}".format(index))

    # Every certificate at position >= 1 acts as the issuer of the previous
    # one, so it has to carry is_ca exactly True.
    for index in range(1, len(chain)):
        certificate = chain[index]
        if isinstance(certificate, dict) and certificate.get("is_ca") is not True:
            issues.append(
                "intermediate certificate at index {0} is not a CA".format(index)
            )

    return issues


def _coerce_parsed(attestation):
    """Use an already normalised mapping directly, otherwise parse it."""
    if (
        isinstance(attestation, dict)
        and {"fmt", "attStmt", "authData"}.issubset(attestation.keys())
        and isinstance(attestation.get("attStmt"), dict)
        and isinstance(attestation.get("authData"), dict)
    ):
        return attestation
    return parse_attestation(attestation)


def check_nonce(attestation, client_data_hash):
    """Return True when the attestation claims the supplied client data hash."""
    if not _is_hex_digest(client_data_hash):
        return False
    try:
        parsed = _coerce_parsed(attestation)
        claimed = parsed["attStmt"].get("clientDataHash")
    except (TypeError, ValueError, KeyError, AttributeError):
        return False
    return _is_hex_digest(claimed) and _safe_equal(claimed, client_data_hash)


def check_rp_id_hash(attestation, rp_id):
    """Return True when the authenticator data is bound to the relying party."""
    if not isinstance(rp_id, str) or not rp_id:
        return False
    try:
        parsed = _coerce_parsed(attestation)
        actual = parsed["authData"].get("rpIdHash")
    except (TypeError, ValueError, KeyError, AttributeError):
        return False
    expected = hashlib.sha256(rp_id.encode("utf-8")).hexdigest()
    return _is_hex_digest(actual) and _safe_equal(actual, expected)


def check_self_attestation(attestation, policy):
    """Return True when the self attestation category is acceptable.

    Attestations carrying an ``x5c`` chain and the ``none`` format are not self
    attestations and therefore pass this policy gate vacuously.  A packed
    statement without ``x5c`` is self attestation and is only allowed when the
    policy contains ``allow_self_attestation is True`` literally.
    """
    if not isinstance(policy, dict):
        policy = {}
    try:
        parsed = _coerce_parsed(attestation)
        statement = parsed["attStmt"]
        fmt = parsed["fmt"]
    except (TypeError, ValueError, KeyError, AttributeError):
        return False

    if fmt == "none" or statement.get("x5c"):
        return True
    # A self attestation needs a proof signature evaluated separately; a
    # missing signature cannot be considered an allowed self attestation.
    if not statement.get("sig"):
        return False
    return policy.get("allow_self_attestation") is True


def _client_data_hash(client_data):
    try:
        if isinstance(client_data, dict):
            return _digest(_canonical(client_data))
        if isinstance(client_data, str):
            return _digest(client_data)
        if isinstance(client_data, (bytes, bytearray)):
            return hashlib.sha256(bytes(client_data)).hexdigest()
    except (TypeError, ValueError):
        return None
    return None


def verify_attestation(attestation, client_data, policy):
    """Run the whole review and aggregate every contract conclusion.

    Every return path yields the same report shape with all seven check keys.
    """
    if not isinstance(policy, dict):
        policy = {}

    report = _empty_report()

    try:
        parsed = parse_attestation(attestation)
    except Exception as exc:  # malformed proof: fail closed, full report
        report["reasons"].append("malformed attestation: {0}".format(exc))
        report["ok"] = False
        return report

    fmt = parsed["fmt"]
    statement = parsed["attStmt"]
    auth_data = parsed["authData"]
    report["fmt"] = fmt
    report["credential_id"] = auth_data["attestedCredentialData"].get(
        "credentialId"
    )
    checks = report["checks"]
    reasons = report["reasons"]

    # 1. declared format / policy -----------------------------------------
    if check_fmt(fmt, policy):
        checks["format"] = True
    else:
        reasons.append("format is not allowed by policy: {0!r}".format(fmt))

    # 2. trusted roots configuration and certificate chain ----------------
    chain = statement.get("x5c")
    if chain:
        roots = policy.get("trusted_roots")
        root_pool = _as_non_empty_collection(roots) or []
        if root_pool:
            checks["roots"] = True
        chain_issues = verify_chain(chain, root_pool)
        if chain_issues:
            reasons.extend(
                "certificate chain: {0}".format(issue) for issue in chain_issues
            )
        else:
            checks["chain"] = True
    else:
        # No chain is presented (self attestation / none): chain and root
        # gates impose no additional requirement here.
        checks["chain"] = True
        checks["roots"] = True

    # 3. self attestation policy gate --------------------------------------
    if check_self_attestation(parsed, policy):
        checks["selfAttestation"] = True
    else:
        reasons.append(
            "self attestation is not explicitly allowed by policy"
        )

    # 4. relying party binding --------------------------------------------
    rp_id = policy.get("rp_id")
    if check_rp_id_hash(parsed, rp_id):
        checks["rpIdHash"] = True
    else:
        reasons.append(
            "authenticator data is not bound to relying party: {0!r}".format(
                rp_id
            )
        )

    # The "none" format has no proof signature and does not take part in
    # challenge / signature checks; everything above still applies.
    if fmt == "none":
        checks["nonce"] = True
        checks["signature"] = True
        report["ok"] = not reasons
        return report

    # 5. challenge / client data binding ----------------------------------
    client_hash = _client_data_hash(client_data)
    if client_hash is None:
        reasons.append("client data is missing or malformed")
    else:
        if check_nonce(parsed, client_hash):
            checks["nonce"] = True
        else:
            reasons.append("client data hash does not match the attestation")

        # 6. complete coverage and proof signature -------------------------
        covered = statement.get("covered") or []
        missing = [name for name in _AUTH_DATA_FIELDS if name not in covered]
        if missing:
            reasons.append(
                "attestation proof does not cover authenticator data "
                "fields: {0}".format(", ".join(missing))
            )
        else:
            if chain:
                signer_key = chain[0].get("public_key")
            else:
                signer_key = auth_data["attestedCredentialData"].get(
                    "credentialPublicKey"
                )
            if _signature_ok(
                signer_key,
                auth_data,
                covered,
                client_hash,
                statement.get("sig"),
            ):
                checks["signature"] = True
            else:
                reasons.append(
                    "attestation proof does not verify over authenticator "
                    "data and client data hash"
                )

    report["ok"] = not reasons
    return report


def attest_batch(requests, policy):
    """Review a batch of registration attempts, each fully independent."""
    results = []
    for request in requests or []:
        if not isinstance(request, dict):
            report = _empty_report()
            report["reasons"].append("request must be a mapping")
            results.append(report)
            continue
        results.append(
            verify_attestation(
                request.get("attestation"),
                request.get("client_data"),
                policy,
            )
        )
    return {
        "ok": bool(results) and all(result.get("ok") is True for result in results),
        "results": results,
    }
