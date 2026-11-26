"""Public regression tests for the attestation review pipeline."""

import hashlib
import json


from attest import (
    attest_batch,
    check_nonce,
    check_self_attestation,
    parse_attestation,
    verify_chain,
)

RP_ID = "example.com"
CLIENT_DATA = {
    "type": "webauthn.create",
    "challenge": "challenge-1",
    "origin": "https://example.com",
}
COVERED_FIELDS = ["attestedCredentialData", "counter", "extensions", "flags", "rpIdHash"]


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sign(signer_key, message):
    return digest(signer_key + "." + message)


def cert_body(cert):
    fields = ("is_ca", "issuer", "public_key", "serial", "subject")
    return {name: cert[name] for name in fields}


def make_cert(subject, issuer, public_key, signer_key, is_ca, serial):
    cert = {
        "subject": subject,
        "issuer": issuer,
        "public_key": public_key,
        "serial": serial,
        "is_ca": is_ca,
    }
    cert["signature"] = sign(signer_key, canonical(cert_body(cert)))
    return cert


def make_chain():
    root = make_cert("CN=Root", "CN=Root", "root-key", "root-key", True, "01")
    intermediate = make_cert(
        "CN=Intermediate", "CN=Root", "intermediate-key", "root-key", True, "02"
    )
    leaf = make_cert(
        "CN=Leaf", "CN=Intermediate", "leaf-key", "intermediate-key", False, "03"
    )
    return root, intermediate, leaf


def make_other_chain():
    root = make_cert("CN=Other Root", "CN=Other Root", "other-root-key", "other-root-key", True, "11")
    intermediate = make_cert(
        "CN=Other Intermediate", "CN=Other Root", "other-intermediate-key", "other-root-key", True, "12"
    )
    leaf = make_cert(
        "CN=Other Leaf",
        "CN=Other Intermediate",
        "other-leaf-key",
        "other-intermediate-key",
        False,
        "13",
    )
    return root, intermediate, leaf


def make_auth_data(rp_id=RP_ID, extensions=None):
    return {
        "rpIdHash": digest(rp_id),
        "flags": {"up": True, "uv": True, "at": True},
        "counter": 0,
        "attestedCredentialData": {
            "aaguid": "00000000000000000000000000000000",
            "credentialId": "credential-1",
            "credentialPublicKey": "credential-key-1",
        },
        "extensions": extensions if extensions is not None else {},
    }


def make_attestation(
    client_data=CLIENT_DATA,
    chain=None,
    covered=None,
    signer_key="leaf-key",
    rp_id=RP_ID,
    with_chain=True,
):
    covered = list(covered if covered is not None else COVERED_FIELDS)
    auth_data = make_auth_data(rp_id=rp_id)
    client_hash = digest(canonical(client_data))
    message = canonical({name: auth_data[name] for name in covered}) + "." + client_hash
    statement = {
        "alg": -7,
        "sig": sign(signer_key, message),
        "clientDataHash": client_hash,
        "covered": covered,
    }
    if with_chain:
        if chain is None:
            _, intermediate, leaf_cert = make_chain()
            chain = [leaf_cert, intermediate]
        statement["x5c"] = list(chain)
    return {"fmt": "packed", "attStmt": statement, "authData": auth_data}


def policy(**overrides):
    root = make_chain()[0]
    base = {
        "allowed_formats": ["packed"],
        "trusted_roots": [root],
        "rp_id": RP_ID,
    }
    base.update(overrides)
    return base


def test_parse_attestation_requires_a_declared_format():
    attestation = make_attestation()
    parsed = parse_attestation(attestation)
    assert parsed["fmt"] == "packed"
    assert parsed["authData"]["rpIdHash"] == digest(RP_ID)
    unknown = json.loads(json.dumps(attestation))
    unknown["fmt"] = "packed-v9"
    try:
        parse_attestation(unknown)
    except ValueError:
        return
    raise AssertionError("an unknown attestation format must be rejected")


def test_verify_chain_accepts_trusted_chain_and_rejects_untrusted():
    root, intermediate, leaf = make_chain()
    other_root, other_intermediate, other_leaf = make_other_chain()
    assert verify_chain([leaf, intermediate], [root]) == []
    assert verify_chain([other_leaf, other_intermediate], [root]) != []


def test_check_nonce_binds_client_data_hash():
    attestation = parse_attestation(make_attestation())
    client_hash = attestation["attStmt"]["clientDataHash"]
    assert check_nonce(attestation, client_hash) is True
    assert check_nonce(attestation, "f" * 64) is False


def test_self_attestation_requires_explicit_policy():
    attestation = parse_attestation(
        make_attestation(covered=COVERED_FIELDS, signer_key="credential-key-1", with_chain=False)
    )
    assert check_self_attestation(attestation, {}) is False
    assert check_self_attestation(attestation, {"allow_self_attestation": False}) is False
    assert check_self_attestation(attestation, {"allow_self_attestation": True}) is True


def test_attest_batch_keeps_requests_independent():
    _, _, leaf = make_chain()
    root, other_intermediate, other_leaf = make_other_chain()
    valid = make_attestation()
    untrusted = make_attestation(
        covered=COVERED_FIELDS,
        chain=[other_leaf, other_intermediate],
        signer_key="other-leaf-key",
    )
    result = attest_batch(
        [
            {"attestation": valid, "client_data": CLIENT_DATA},
            {"attestation": untrusted, "client_data": CLIENT_DATA},
        ],
        policy(),
    )
    assert len(result["results"]) == 2
    assert result["results"][0]["ok"] is True
    assert result["results"][1]["ok"] is False