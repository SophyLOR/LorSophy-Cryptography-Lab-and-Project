import time

import numpy as np
import pytest

from core.encryption import ReplayError
from media.media_processor import (VideoLoopback, VideoRunner, cipher_to_image,
                                   decode_jpeg, encode_jpeg, MediaError)
from media.queues import DropOldestQueue
from media.video_capture import (CameraError, Frame, OpenCVCameraSource, SyntheticSource)
from monitoring.statistics import stats


def frames(n=5, w=320, h=240):
    src = SyntheticSource(w, h, fps=1000)
    src.open()
    return [Frame(src.read(), int(time.time() * 1000), i) for i in range(n)]


# ---- queue ---------------------------------------------------------------
def test_queue_drops_oldest():
    q = DropOldestQueue(3)
    drops = [q.put(i) for i in range(5)]
    assert drops == [False, False, False, True, True]
    assert q.dropped == 2 and len(q) == 3
    assert [q.get(0.1) for _ in range(3)] == [2, 3, 4]


def test_queue_timeout_and_close():
    q = DropOldestQueue(2)
    t0 = time.monotonic()
    assert q.get(0.1) is None and time.monotonic() - t0 >= 0.09
    q.put("x"); q.close()
    assert q.get(0.1) == "x" and q.get(0.1) is None and q.closed


# ---- codec ---------------------------------------------------------------
def test_jpeg_roundtrip():
    img = frames(1)[0].image
    out = decode_jpeg(encode_jpeg(img, 90))
    assert out.shape == img.shape
    assert np.abs(out.astype(int) - img.astype(int)).mean() < 8


def test_invalid_jpeg_rejected():
    with pytest.raises(MediaError):
        decode_jpeg(b"definitely not a jpeg")


def test_cipher_image_shape_and_noise():
    ct = np.random.default_rng(1).bytes(50_000)
    img = cipher_to_image(ct)
    assert img.shape == (120, 160) and img.dtype == np.uint8
    assert 100 < img.mean() < 155
    assert cipher_to_image(b"\x01" * 10).shape == (1, 160)
    assert cipher_to_image(b"\x01" * 16_000).shape == (100, 160)


# ---- encrypted loopback ----------------------------------------------------
def test_loopback_roundtrip():
    lb = VideoLoopback(quality=85)
    reps = [lb.process(f) for f in frames(10)]
    assert all(r.ok and r.status == "Protected" for r in reps)
    assert [r.seq for r in reps] == list(range(10))
    r = reps[0]
    assert r.decrypted.shape == r.original.shape
    assert r.wire_bytes > r.jpeg_bytes and r.overhead_bytes == 62
    assert r.raw_bytes == 320 * 240 * 3 and r.jpeg_bytes < r.raw_bytes
    assert r.enc_ms >= 0 and r.dec_ms >= 0 and r.latency_ms >= 0
    assert r.cipher_image.shape[1] == 160 and r.hex_preview


def test_tampered_frame_rejected_then_stream_recovers():
    lb = VideoLoopback()
    before = stats.snapshot().auth_failures
    fs = frames(4)
    assert lb.process(fs[0]).ok
    lb.tamper_next()
    bad = lb.process(fs[1])
    assert not bad.ok and bad.tampered and bad.status == "Authentication Failed"
    assert bad.decrypted is None
    assert stats.snapshot().auth_failures == before + 1
    assert lb.process(fs[2]).ok and lb.process(fs[3]).ok


def test_replayed_packet_rejected():
    lb = VideoLoopback()
    sent = lb.sender.send(frames(1)[0])
    wire = sent.packet.to_bytes()
    lb.receiver.receive(wire)
    before = stats.snapshot().replays_rejected
    with pytest.raises(ReplayError):
        lb.receiver.receive(wire)
    assert stats.snapshot().replays_rejected == before + 1


# ---- error handling ----------------------------------------------------------
def test_missing_camera_raises_clear_error():
    with pytest.raises(CameraError, match="Cannot open"):
        OpenCVCameraSource(index=99).open()


def test_runner_reports_missing_camera_without_crashing():
    r = VideoRunner(OpenCVCameraSource(index=99))
    r.start()
    t0 = time.monotonic()
    while r.state not in ("error", "stopped") and time.monotonic() - t0 < 5:
        time.sleep(0.05)
    assert r.state == "error" and "Cannot open" in r.error
    r.stop()


# ---- threaded end to end ------------------------------------------------------
def test_runner_end_to_end_with_synthetic_source():
    r = VideoRunner(SyntheticSource(320, 240, fps=60), quality=80)
    r.start()
    t0 = time.monotonic()
    while r.processed < 15 and time.monotonic() - t0 < 8:
        time.sleep(0.05)
    assert r.state == "running" and r.error is None
    rep = r.latest()
    assert rep is not None and rep.ok
    assert r.fps() > 5
    r.stop()
    assert r.state == "stopped"
    assert not r.capture.is_alive()


def test_slow_consumer_does_not_build_backlog():
    q = DropOldestQueue(3)
    from media.video_capture import CaptureThread
    ct = CaptureThread(SyntheticSource(160, 120, fps=500), q)
    ct.start()
    time.sleep(0.5)                      # nobody consumes
    ct.stop(); ct.join(2)
    assert len(q) <= 3 and q.dropped > 10