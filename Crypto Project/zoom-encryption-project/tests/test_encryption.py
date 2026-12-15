import dataclasses
import os

import pytest

from core.encryption import (AuthenticationError, InvalidKeyError, NonceMismatchError,
                             ReplayError, SessionMismatchError, StaleError,
                             StreamDecryptor, StreamEncryptor)
from core.packet import ALICE_ID, BOB_ID, MEDIA_AUDIO, MEDIA_VIDEO, make_nonce

SID = b"\x01" * 8


@pytest.fixture
def pair():
    key = os.urandom(32)
    return (StreamEncryptor(key, SID, ALICE_ID, MEDIA_VIDEO),
            StreamDecryptor(key, SID, ALICE_ID, MEDIA_VIDEO))


def test_roundtrip(pair):
    enc, dec = pair
    msg = os.urandom(5000)
    res = dec.open(enc.seal(msg).packet)
    assert res.plaintext == msg
    assert res.decrypt_ms >= 0


def test_roundtrip_via_wire_bytes(pair):
    enc, dec = pair
    assert dec.open(enc.seal(b"hello").packet.to_bytes()).plaintext == b"hello"


def test_ciphertext_differs_and_has_tag(pair):
    enc, _ = pair
    pkt = enc.seal(b"A" * 100).packet
    assert pkt.ciphertext[:100] != b"A" * 100
    assert len(pkt.ciphertext) == 100 + 16


def test_same_plaintext_gives_different_ciphertext(pair):
    enc, _ = pair
    a, b = enc.seal(b"same").packet, enc.seal(b"same").packet
    assert a.ciphertext != b.ciphertext and a.nonce != b.nonce


def test_nonces_never_repeat(pair):
    enc, _ = pair
    nonces = {enc.seal(b"x").packet.nonce for _ in range(10_000)}
    assert len(nonces) == 10_000


def test_flipped_ciphertext_bit_rejected(pair):
    enc, dec = pair
    p = enc.seal(b"secret media").packet
    bad = bytearray(p.ciphertext); bad[0] ^= 0x01
    with pytest.raises(AuthenticationError):
        dec.open(dataclasses.replace(p, ciphertext=bytes(bad)))


def test_flipped_tag_bit_rejected(pair):
    enc, dec = pair
    p = enc.seal(b"secret media").packet
    bad = bytearray(p.ciphertext); bad[-1] ^= 0x80
    with pytest.raises(AuthenticationError):
        dec.open(dataclasses.replace(p, ciphertext=bytes(bad)))


def test_truncated_ciphertext_rejected(pair):
    enc, dec = pair
    p = enc.seal(b"secret media").packet
    with pytest.raises(AuthenticationError):
        dec.open(dataclasses.replace(p, ciphertext=p.ciphertext[:-1]))


def test_modified_metadata_rejected_by_aad(pair):
    enc, dec = pair
    p = enc.seal(b"data").packet
    with pytest.raises(AuthenticationError):
        dec.open(dataclasses.replace(p, timestamp_ms=p.timestamp_ms + 1))


def test_wrong_nonce_rejected(pair):
    enc, dec = pair
    p = enc.seal(b"data").packet
    with pytest.raises(NonceMismatchError):
        dec.open(dataclasses.replace(p, nonce=b"\x00" * 12))


def test_forged_seq_with_matching_nonce_fails_tag(pair):
    enc, dec = pair
    p = enc.seal(b"data").packet
    forged = dataclasses.replace(p, seq=9, nonce=make_nonce(ALICE_ID, MEDIA_VIDEO, 9))
    with pytest.raises(AuthenticationError):
        dec.open(forged)


def test_wrong_key_rejected():
    enc = StreamEncryptor(os.urandom(32), SID, ALICE_ID, MEDIA_VIDEO)
    dec = StreamDecryptor(os.urandom(32), SID, ALICE_ID, MEDIA_VIDEO)
    with pytest.raises(AuthenticationError):
        dec.open(enc.seal(b"x").packet)


@pytest.mark.parametrize("bad", [b"short", b"\x00" * 31, b"\x00" * 33, "string", None])
def test_invalid_key_rejected(bad):
    with pytest.raises(InvalidKeyError):
        StreamEncryptor(bad, SID, ALICE_ID, MEDIA_VIDEO)


def test_session_and_stream_mismatch():
    key = os.urandom(32)
    enc = StreamEncryptor(key, SID, ALICE_ID, MEDIA_VIDEO)
    p = enc.seal(b"x").packet
    for dec in (StreamDecryptor(key, b"\x02" * 8, ALICE_ID, MEDIA_VIDEO),
                StreamDecryptor(key, SID, BOB_ID, MEDIA_VIDEO),
                StreamDecryptor(key, SID, ALICE_ID, MEDIA_AUDIO)):
        with pytest.raises(SessionMismatchError):
            dec.open(p)


def test_replay_rejected(pair):
    enc, dec = pair
    p = enc.seal(b"x").packet
    dec.open(p)
    with pytest.raises(ReplayError):
        dec.open(p)


def test_reordering_allowed_but_not_duplicates(pair):
    enc, dec = pair
    pkts = [enc.seal(bytes([i])).packet for i in range(5)]
    for i in (4, 2, 3, 1, 0):
        assert dec.open(pkts[i]).plaintext == bytes([i])
    for p in pkts:
        with pytest.raises(ReplayError):
            dec.open(p)


def test_dropped_packets_do_not_block_stream(pair):
    enc, dec = pair
    pkts = [enc.seal(b"x").packet for _ in range(10)]
    for i in (0, 3, 9):
        dec.open(pkts[i])


def test_stale_packet_rejected(pair):
    enc, dec = pair
    pkts = [enc.seal(b"x").packet for _ in range(300)]
    dec.open(pkts[299])
    with pytest.raises(StaleError):
        dec.open(pkts[0])


def test_failed_auth_does_not_advance_replay_window(pair):
    enc, dec = pair
    good = [enc.seal(b"x").packet for _ in range(3)]
    forged = dataclasses.replace(good[0], seq=10**6,
                                 nonce=make_nonce(ALICE_ID, MEDIA_VIDEO, 10**6))
    with pytest.raises(AuthenticationError):
        dec.open(forged)
    for p in good:                       # legitimate traffic still accepted
        dec.open(p)