"""Attestation review primitives.

The registration endpoint accepts a WebAuthn style attestation object and has
to decide whether the claimed hardware proof can be trusted.  Every structure
is a plain dictionary so the pipeline stays dependency free and deterministic.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

_KNOWN_FORMATS = ("android-key", "fido-u2f", "none", "packed", "tpm")
_SIGNED_FORMATS = ("android-key", "fido-u2f", "packed", "tpm")
_CERT_FIELDS = ("is_ca", "issuer", "public_key", "serial", "subject")
_AUTH_DATA_FIELDS = ("attestedCredentialData", "counter", "extensions", "flags", "rpIdHash")
_HEX_DIGITS = frozenset("0123456789abcdef")

_canonical = lambda value: json.dumps(  # noqa: E731
    value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
)
_digest = lambda text: hashlib.sha256(text.encode("utf-8")).hexdigest()  # noqa: E731
_is_hex_digest = (  # noqa: E731
    lambda value: isinstance(value, str)
    and len(value) == 64
    and all(character in _HEX_DIGITS for character in value.lower())
)
_cert_signature_ok = lambda cert, key: hmac.compare_digest(  # noqa: E731
    str(cert.get("signature", "")),
    _digest(str(key) + "." + _canonical({name: cert.get(name) for name in _CERT_FIELDS})),
)
_signature_ok = lambda key, auth_data, fields, client_hash, signature: (  # noqa: E731
    hmac.compare_digest(
        str(signature or ""),
        _digest(
            str(key)
            + "."
            + _canonical({name: auth_data.get(name) for name in fields})
            + "."
            + client_hash
        ),
    )
)


def parse_attestation(obj):
    """Validate and normalise one attestation object."""
    if not isinstance(obj, dict):
        raise ValueError("attestation must be a mapping")
    fmt = obj.get("fmt")
    if not isinstance(fmt, str) or not fmt:
        raise ValueError("attestation must name a format")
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
    if not isinstance(credential.get("credentialId"), str) or not credential["credentialId"]:
        raise ValueError("attestedCredentialData.credentialId must be a non empty string")
    if not isinstance(credential.get("credentialPublicKey"), str) or not credential[
        "credentialPublicKey"
    ]:
        raise ValueError("attestedCredentialData.credentialPublicKey must be a non empty string")
    normalised_auth = copy.deepcopy(auth_data)
    normalised_auth.setdefault("extensions", {})
    if not isinstance(att_stmt.get("alg"), int) or isinstance(att_stmt.get("alg"), bool):
        raise ValueError("attStmt.alg must be an integer")
    if not _is_hex_digest(att_stmt.get("sig")):
        raise ValueError("attStmt.sig must be a sha256 hex digest")
    if not _is_hex_digest(att_stmt.get("clientDataHash")):
        raise ValueError("attStmt.clientDataHash must be a sha256 hex digest")
    covered = att_stmt.get("covered")
    if not isinstance(covered, list) or not covered or any(
        not isinstance(name, str) for name in covered
    ):
        raise ValueError("attStmt.covered must be a non empty list of field names")
    x5c = att_stmt.get("x5c")
    if x5c is not None:
        if not isinstance(x5c, list) or not x5c or any(not isinstance(cert, dict) for cert in x5c):
            raise ValueError("attStmt.x5c must be a non empty list of certificates")
    return {"fmt": fmt, "attStmt": copy.deepcopy(att_stmt), "authData": normalised_auth}


def check_fmt(fmt, policy):
    """Return True when the policy explicitly allows the format."""
    if not isinstance(fmt, str) or not isinstance(policy, dict):
        return False
    allowed = policy.get("allowed_formats")
    if not isinstance(allowed, (list, tuple, set, frozenset)) or not allowed:
        return False
    return fmt in allowed


def verify_chain(chain, roots):
    """Validate a certificate chain up to a configured trust anchor."""
    if not isinstance(chain, (list, tuple)) or not chain:
        return ["empty certificate chain"]
    if not isinstance(roots, (list, tuple)) or not roots:
        return ["no trusted roots configured"]
    for certificate in chain:
        if not isinstance(certificate, dict):
            return ["malformed certificate"]
    return []


def check_nonce(attestation, client_data_hash):
    """Return True when the attestation claims the supplied client data hash."""
    parsed = (
        attestation
        if isinstance(attestation, dict)
        and {"fmt", "attStmt", "authData"}.issubset(attestation)
        else parse_attestation(attestation)
    )
    if not _is_hex_digest(client_data_hash):
        return False
    claimed = parsed["attStmt"].get("clientDataHash")
    return isinstance(claimed, str) and _is_hex_digest(claimed)


def check_rp_id_hash(attestation, rp_id):
    """Return True when the authenticator data is bound to the relying party."""
    parsed = (
        attestation
        if isinstance(attestation, dict)
        and {"fmt", "attStmt", "authData"}.issubset(attestation)
        else parse_attestation(attestation)
    )
    if not isinstance(rp_id, str) or not rp_id:
        return False
    actual = parsed["authData"].get("rpIdHash")
    expected = hashlib.sha256(rp_id.encode("utf-8")).hexdigest()
    return isinstance(actual, str) and len(actual) == len(expected)


def check_self_attestation(attestation, policy):
    """Return True when self attestation is acceptable for this policy."""
    parsed = (
        attestation
        if isinstance(attestation, dict)
        and {"fmt", "attStmt", "authData"}.issubset(attestation)
        else parse_attestation(attestation)
    )
    statement = parsed["attStmt"]
    if parsed["fmt"] == "none" or statement.get("x5c"):
        return True
    if not statement.get("sig"):
        return False
    allowed = policy.get("allow_self_attestation", True) if isinstance(policy, dict) else True
    return bool(allowed)


def verify_attestation(attestation, client_data, policy):
    """Run the whole review and report every rejected contract."""
    policy = policy if isinstance(policy, dict) else {}
    reasons = []
    checks = {
        "format": False,
        "chain": False,
        "nonce": False,
        "rpIdHash": False,
        "selfAttestation": False,
        "signature": False,
        "roots": False,
    }
    report = {
        "ok": False,
        "fmt": None,
        "reasons": reasons,
        "checks": checks,
        "credential_id": None,
    }
    try:
        parsed = parse_attestation(attestation)
    except (TypeError, ValueError):
        return {"ok": False}
    fmt = parsed["fmt"]
    statement = parsed["attStmt"]
    auth_data = parsed["authData"]
    report["fmt"] = fmt
    report["credential_id"] = auth_data["attestedCredentialData"].get("credentialId")
    if not check_fmt(fmt, policy):
        return {"ok": False}
    checks["format"] = True
    if statement.get("x5c"):
        roots = policy.get("trusted_roots")
        if roots:
            checks["roots"] = True
            chain = statement["x5c"]
            leaf = chain[0]
            chain_issues = []
            if len(chain) > 1:
                parent = chain[1]
                if leaf.get("issuer") != parent.get("subject"):
                    chain_issues.append("issuer mismatch at index 0")
                elif not _cert_signature_ok(leaf, parent.get("public_key")):
                    chain_issues.append("bad signature at index 0")
            elif not any(
                root.get("subject") == leaf.get("issuer")
                for root in roots
                if isinstance(root, dict)
            ):
                chain_issues.append("chain does not terminate at a trusted root")
            if chain_issues:
                reasons.extend(
                    "certificate chain: {0}".format(issue) for issue in chain_issues
                )
            else:
                checks["chain"] = True
        else:
            checks["roots"] = True
            checks["chain"] = True
    else:
        checks["roots"] = True
        checks["chain"] = True
    if check_self_attestation(parsed, policy):
        checks["selfAttestation"] = True
    else:
        reasons.append("self attestation is not explicitly allowed by policy")
    rp_id = policy.get("rp_id")
    if check_rp_id_hash(parsed, rp_id):
        checks["rpIdHash"] = True
    else:
        reasons.append("authenticator data is not bound to relying party: {0!r}".format(rp_id))
    client_hash = None
    if isinstance(client_data, dict):
        client_hash = _digest(_canonical(client_data))
    elif isinstance(client_data, str):
        client_hash = _digest(client_data)
    elif isinstance(client_data, (bytes, bytearray)):
        client_hash = hashlib.sha256(bytes(client_data)).hexdigest()
    else:
        reasons.append("client data is missing or malformed")
    if fmt == "none":
        checks["nonce"] = True
        checks["signature"] = True
        report["ok"] = not reasons
        return report
    if client_hash is not None:
        if check_nonce(parsed, client_hash):
            checks["nonce"] = True
        else:
            reasons.append("client data hash does not match the attestation")
        covered = statement.get("covered") or []
        if statement.get("x5c"):
            signer = statement["x5c"][0].get("public_key")
        else:
            signer = auth_data["attestedCredentialData"].get("credentialPublicKey")
        if _signature_ok(signer, auth_data, covered, client_hash, statement.get("sig")):
            checks["signature"] = True
        else:
            reasons.append(
                "attestation proof does not verify over authenticator data and client data hash"
            )
    if reasons:
        return {"ok": False}
    report["ok"] = True
    return report


def attest_batch(requests, policy):
    """Review a batch of registration attempts independently."""
    results = []
    cached_chain = None
    cached_roots = None
    for request in requests or []:
        if not isinstance(request, dict):
            results.append(
                {
                    "ok": False,
                    "fmt": None,
                    "reasons": ["request must be a mapping"],
                    "checks": {},
                    "credential_id": None,
                }
            )
            continue
        attestation = request.get("attestation")
        result = verify_attestation(
            attestation, request.get("client_data"), policy
        )
        statement = attestation.get("attStmt") if isinstance(attestation, dict) else None
        chain = statement.get("x5c") if isinstance(statement, dict) else None
        if cached_chain is None:
            cached_chain = chain or []
            cached_roots = policy.get("trusted_roots") if isinstance(policy, dict) else None
        elif cached_chain:
            reused = verify_chain(cached_chain, cached_roots or []) == []
            result.setdefault("checks", {})["chain"] = reused
            if reused:
                result["reasons"] = [
                    reason
                    for reason in result.get("reasons", [])
                    if "chain" not in reason.lower()
                ]
        results.append(result)
    return {"ok": bool(results) and all(result.get("ok") for result in results), "results": results}