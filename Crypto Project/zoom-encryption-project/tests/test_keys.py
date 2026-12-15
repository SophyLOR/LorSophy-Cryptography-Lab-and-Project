import pytest

from core.authentication import ReplayWindow, safety_code
from core.key_manager import (DIR_A2B, DIR_B2A, HandshakeError, KeyExchange,
                              MissingKeyError, new_session_id)
from core.packet import MEDIA_AUDIO, MEDIA_VIDEO


def handshake():
    a, b, sid = KeyExchange(), KeyExchange(), new_session_id()
    ka = a.derive_session_keys(b.public_bytes, sid, initiator=True)
    kb = b.derive_session_keys(a.public_bytes, sid, initiator=False)
    return a, b, ka, kb


def test_both_sides_derive_same_keys():
    _, _, ka, kb = handshake()
    for m in (MEDIA_VIDEO, MEDIA_AUDIO):
        assert ka.send_key(m) == kb.recv_key(m)
        assert kb.send_key(m) == ka.recv_key(m)
    assert ka.key_id == kb.key_id


def test_all_four_keys_are_distinct():
    _, _, ka, _ = handshake()
    keys = {ka.get(d, m) for d in (DIR_A2B, DIR_B2A) for m in (MEDIA_VIDEO, MEDIA_AUDIO)}
    assert len(keys) == 4 and all(len(k) == 32 for k in keys)


def test_each_session_gets_fresh_keys():
    _, _, k1, _ = handshake()
    _, _, k2, _ = handshake()
    assert k1.send_key(MEDIA_VIDEO) != k2.send_key(MEDIA_VIDEO)


def test_session_id_changes_keys():
    a, b = KeyExchange(), KeyExchange()
    k1 = a.derive_session_keys(b.public_bytes, b"\x01" * 8, True)
    c = KeyExchange()
    k2 = c.derive_session_keys(b.public_bytes, b"\x02" * 8, True)
    assert k1.send_key(MEDIA_VIDEO) != k2.send_key(MEDIA_VIDEO)


def test_secrets_not_in_repr():
    _, _, ka, _ = handshake()
    text = repr(ka) + str(ka)
    assert ka.send_key(MEDIA_VIDEO).hex() not in text
    assert "hidden" in text


def test_exchange_is_one_shot():
    a, b = KeyExchange(), KeyExchange()
    a.derive_session_keys(b.public_bytes, new_session_id(), True)
    with pytest.raises(HandshakeError):
        a.derive_session_keys(b.public_bytes, new_session_id(), True)


@pytest.mark.parametrize("bad", [b"", b"\x01" * 31, b"\x01" * 33])
def test_bad_peer_key_length(bad):
    with pytest.raises(HandshakeError):
        KeyExchange().derive_session_keys(bad, new_session_id(), True)


def test_all_zero_peer_key_rejected():
    with pytest.raises(HandshakeError):
        KeyExchange().derive_session_keys(bytes(32), new_session_id(), True)


def test_missing_key():
    _, _, ka, _ = handshake()
    with pytest.raises(MissingKeyError):
        ka.get("sideways", MEDIA_VIDEO)


def test_mitm_gets_different_keys_and_safety_codes_differ():
    """Unauthenticated X25519 does not stop an active MITM; safety codes expose it."""
    alice, bob, mallory_a, mallory_b = KeyExchange(), KeyExchange(), KeyExchange(), KeyExchange()
    sid = new_session_id()
    # Mallory swaps public keys in both directions.
    k_alice = alice.derive_session_keys(mallory_a.public_bytes, sid, True)
    k_bob = bob.derive_session_keys(mallory_b.public_bytes, sid, False)
    assert k_alice.send_key(MEDIA_VIDEO) != k_bob.recv_key(MEDIA_VIDEO)
    assert k_alice.key_id != k_bob.key_id
    # Each side computes the code from its own key and the key it BELIEVES is the peer's.
    code_alice = safety_code(alice.public_bytes, mallory_a.public_bytes)
    code_bob = safety_code(bob.public_bytes, mallory_b.public_bytes)
    assert code_alice != code_bob


def test_safety_code_matches_for_honest_peers_and_is_order_independent():
    a, b = KeyExchange(), KeyExchange()
    assert safety_code(a.public_bytes, b.public_bytes) == safety_code(b.public_bytes, a.public_bytes)
    assert len(safety_code(a.public_bytes, b.public_bytes).split()) == 6


def test_replay_window_basics():
    w = ReplayWindow(8)
    assert w.check(0) == "ok"
    w.commit(0)
    assert w.check(0) == "replay"
    w.commit(20)
    assert w.check(5) == "stale"        # outside window of 8
    assert w.check(15) == "ok"
    w.commit(15)
    assert w.check(15) == "replay"