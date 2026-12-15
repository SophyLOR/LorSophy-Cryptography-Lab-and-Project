import os
import time

import numpy as np
import pytest

from core.encryption import StreamEncryptor
from core.packet import ALICE_ID, MEDIA_AUDIO
from media.audio_capture import (AudioChunk, AudioError, ChunkAssembler, MicrophoneCapture,
                                 ToneCapture, chunk_samples, list_input_devices)
from media.audio_player import AudioPlayer, JitterBuffer
from media.audio_processor import (AudioFormatError, AudioLoopback, AudioReceiver, AudioRunner,
                                   RollingBuffer, dbfs)
from media.queues import DropOldestQueue
from monitoring.statistics import stats


# ---- fake sounddevice ------------------------------------------------------------
class FakeStream:
    def __init__(self, rate, blocksize, callback):
        self.rate, self.blocksize, self.callback = rate, blocksize, callback
        self.started = self.closed = False

    def start(self): self.started = True
    def stop(self): self.started = False
    def close(self): self.closed = True
    def feed(self, data, status=None): self.callback(data, len(data) // 2, None, status)


class FakeSD:
    def __init__(self, bad_rates=(), message="Invalid sample rate"):
        self.bad_rates, self.message, self.streams = set(bad_rates), message, []

    def RawInputStream(self, samplerate, channels, dtype, blocksize, device, callback):
        if samplerate in self.bad_rates:
            raise OSError(self.message)
        s = FakeStream(samplerate, blocksize, callback); self.streams.append(s); return s

    RawOutputStream = RawInputStream

    def query_devices(self):
        return [{"name": "HDMI", "max_input_channels": 0},
                {"name": "Mic A", "max_input_channels": 2},
                {"name": "Mic B", "max_input_channels": 1}]


def make_chunks(n, rate=16000, amp=8000):
    k = chunk_samples(rate)
    out = []
    for i in range(n):
        t = (i * k + np.arange(k)) / rate
        pcm = (amp * np.sin(2 * np.pi * 300 * t)).astype("<i2").tobytes()
        out.append(AudioChunk(pcm, int(time.time() * 1000), i))
    return out


# ---- assembler / devices -------------------------------------------------------------
def test_chunk_assembler_makes_exact_chunks():
    a = ChunkAssembler(640)
    got = a.feed(b"\x01" * 100) + a.feed(b"\x02" * 1000) + a.feed(b"\x03" * 200)
    assert [len(c) for c in got] == [640, 640]
    assert len(a.feed(b"\x00" * 10_000)) >= 15


def test_chunk_sizes():
    assert chunk_samples(16000) == 320 and chunk_samples(48000) == 960 and chunk_samples(44100) == 882


def test_list_input_devices_filters_outputs():
    devs = list_input_devices(FakeSD())
    assert [d.name for d in devs] == ["Mic A", "Mic B"]


# ---- microphone (fake hardware) ----------------------------------------------------------
def test_microphone_uses_16k_and_chunks_audio():
    sd, q = FakeSD(), DropOldestQueue(50)
    mic = MicrophoneCapture(sd_module=sd)
    mic.start(q)
    assert mic.rate == 16000
    sd.streams[0].feed(b"\x01\x00" * 500)
    sd.streams[0].feed(b"\x01\x00" * 500)
    chunk = q.get(0.1)
    assert len(chunk.pcm) == 640 and chunk.index == 0 and mic.captured == 3
    mic.stop()
    assert sd.streams[0].closed


def test_microphone_falls_back_to_48k():
    sd, q = FakeSD(bad_rates={16000}), DropOldestQueue(10)
    mic = MicrophoneCapture(sd_module=sd)
    mic.start(q)
    assert mic.rate == 48000
    sd.streams[0].feed(b"\x00\x00" * 960)
    assert len(q.get(0.1).pcm) == 1920


def test_microphone_busy_and_permission_messages():
    with pytest.raises(AudioError, match="in use"):
        MicrophoneCapture(sd_module=FakeSD(bad_rates={16000, 48000, 44100}, message="Device unavailable")).start(DropOldestQueue(1))
    with pytest.raises(AudioError, match="denied"):
        MicrophoneCapture(sd_module=FakeSD(bad_rates={16000, 48000, 44100}, message="Permission denied")).start(DropOldestQueue(1))
    with pytest.raises(AudioError, match="Cannot open"):
        MicrophoneCapture(sd_module=FakeSD(bad_rates={16000, 48000, 44100})).start(DropOldestQueue(1))


def test_xruns_counted():
    sd, q = FakeSD(), DropOldestQueue(10)
    mic = MicrophoneCapture(sd_module=sd)
    mic.start(q)
    sd.streams[0].feed(b"\x00\x00" * 320, status="input overflow")
    assert mic.xruns == 1


# ---- jitter buffer --------------------------------------------------------------------------
def pcm(i): return bytes([i]) * 640


def test_jitter_prefill_then_in_order():
    j = JitterBuffer(prefill=3)
    j.push(0, pcm(0)); j.push(1, pcm(1))
    assert j.pop() is None                       # still pre-buffering
    j.push(2, pcm(2))
    assert [j.pop(), j.pop(), j.pop()] == [pcm(0), pcm(1), pcm(2)]
    assert j.pop() is None and j.underruns == 1


def test_jitter_reorders():
    j = JitterBuffer(prefill=3)
    for s in (2, 0, 1):
        j.push(s, pcm(s))
    assert [j.pop(), j.pop(), j.pop()] == [pcm(0), pcm(1), pcm(2)]


def test_jitter_lost_packet_becomes_silence_slot():
    j = JitterBuffer(prefill=3)
    for s in (0, 1, 3, 4):
        j.push(s, pcm(s))
    assert [j.pop() for _ in range(5)] == [pcm(0), pcm(1), None, pcm(3), pcm(4)]
    assert j.lost == 1


def test_jitter_late_packet_discarded():
    j = JitterBuffer(prefill=2)
    j.push(5, pcm(5)); j.push(6, pcm(6))
    j.pop()
    j.push(1, pcm(1))
    assert j.late == 1 and j.depth == 1


def test_jitter_overflow_drops_oldest():
    j = JitterBuffer(prefill=3, max_depth=4)
    for s in range(6):
        j.push(s, pcm(s))
    assert j.overflow == 2 and j.depth == 4
    assert j.pop() == pcm(2)


def test_jitter_resyncs_after_huge_gap():
    j = JitterBuffer(prefill=3, max_depth=10)
    for s in (0, 1, 2):
        j.push(s, pcm(s))
    assert [j.pop() for _ in range(3)] == [pcm(0), pcm(1), pcm(2)]
    j.push(500, pcm(9))
    assert j.pop() == pcm(9) and j.lost >= 400


# ---- player callback (fake hardware) -------------------------------------------------------------
def test_player_plays_then_silence():
    j = JitterBuffer(prefill=2)
    j.push(0, pcm(1)); j.push(1, pcm(2))
    p = AudioPlayer(j, 16000, sd_module=FakeSD())
    p.start()
    buf = bytearray(640)
    p._callback(buf, 320, None, None); assert bytes(buf) == pcm(1)
    p._callback(buf, 320, None, None); assert bytes(buf) == pcm(2)
    p._callback(buf, 320, None, None); assert bytes(buf) == bytes(640)     # underrun -> silence
    p.stop()


def test_player_handles_different_block_size():
    j = JitterBuffer(prefill=2)
    j.push(0, pcm(1)); j.push(1, pcm(2))
    p = AudioPlayer(j, 16000, sd_module=FakeSD())
    a, b = bytearray(960), bytearray(320)
    p._callback(a, 480, None, None)
    p._callback(b, 160, None, None)
    assert bytes(a) + bytes(b) == (pcm(1) + pcm(2))


# ---- encrypted loopback -----------------------------------------------------------------------------
def test_loopback_is_lossless_and_has_62_byte_overhead():
    lb = AudioLoopback()
    chunks = make_chunks(20)
    reps = [lb.process(c) for c in chunks]
    assert all(r.ok and r.status == "Protected" for r in reps)
    for c, r in zip(chunks, reps):
        assert r.dec.tobytes() == c.pcm            # PCM survives bit-exact
    r = reps[0]
    assert r.pcm_bytes == 640 and r.wire_bytes == 702 and r.overhead_bytes == 62
    assert [x.seq for x in reps] == list(range(20))
    assert r.cipher.tobytes() != r.orig.tobytes()


def test_tamper_rejected_and_stream_recovers():
    lb = AudioLoopback()
    cs, before = make_chunks(4), stats.snapshot().auth_failures
    assert lb.process(cs[0]).ok
    lb.tamper_next()
    bad = lb.process(cs[1])
    assert not bad.ok and bad.tampered and bad.status == "Authentication Failed" and bad.dec is None
    assert "AUTHENTICATION FAILED" in bad.event
    assert stats.snapshot().auth_failures == before + 1
    assert lb.process(cs[2]).ok and lb.process(cs[3]).ok


def test_dropped_packet_counted_and_not_delivered():
    lb = AudioLoopback()
    lb.jitter = JitterBuffer(prefill=1)
    cs, before = make_chunks(3), stats.snapshot().packets_dropped
    lb.process(cs[0])
    lb.drop_next()
    d = lb.process(cs[1])
    assert d.dropped and d.status == "Dropped" and not d.ok
    lb.process(cs[2])
    assert stats.snapshot().packets_dropped == before + 1
    assert [lb.jitter.pop() for _ in range(3)] == [cs[0].pcm, None, cs[2].pcm]   # silence fills the gap


def test_replay_attempt_rejected():
    lb = AudioLoopback()
    before = stats.snapshot().replays_rejected
    lb.replay_next()
    r = lb.process(make_chunks(1)[0])
    assert r.ok and r.event.startswith("REPLAY REJECTED")
    assert stats.snapshot().replays_rejected == before + 1


def test_jitter_receives_decrypted_audio_in_order():
    lb = AudioLoopback()
    lb.jitter = JitterBuffer(prefill=3)
    cs = make_chunks(6)
    for c in cs:
        lb.process(c)
    assert [lb.jitter.pop() for _ in range(6)] == [c.pcm for c in cs]


def test_receiver_rejects_non_pcm_payload():
    from core.encryption import StreamDecryptor
    key, sid = os.urandom(32), b"\x09" * 8
    enc = StreamEncryptor(key, sid, ALICE_ID, MEDIA_AUDIO)
    rx = AudioReceiver(StreamDecryptor(key, sid, ALICE_ID, MEDIA_AUDIO))
    with pytest.raises(AudioFormatError):
        rx.receive(enc.seal(b"abc").packet.to_bytes())          # odd length
    with pytest.raises(AudioFormatError):
        rx.receive(enc.seal(b"").packet.to_bytes())             # empty


def test_dbfs():
    assert dbfs(np.zeros(100, np.int16)) == -90.0
    assert -1 < dbfs(np.full(100, 32767, np.int16)) <= 0
    assert dbfs(np.full(100, 3276, np.int16)) == pytest.approx(-20, abs=0.5)


def test_rolling_buffer():
    rb = RollingBuffer(10)
    rb.append(np.arange(1, 5, dtype=np.int16)); rb.append(np.arange(5, 9, dtype=np.int16))
    assert rb.snapshot().tolist() == [0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
    rb.append(np.arange(100, 130, dtype=np.int16))
    assert rb.snapshot().tolist() == list(range(120, 130))


# ---- threaded runner --------------------------------------------------------------------------------------
def wait_for(cond, timeout=6):
    t0 = time.monotonic()
    while not cond() and time.monotonic() - t0 < timeout:
        time.sleep(0.02)
    return cond()


def test_runner_end_to_end_with_tone():
    r = AudioRunner(ToneCapture(16000), sd_module=FakeSD())
    r.start()
    assert wait_for(lambda: r.processed >= 30)
    assert r.state == "running" and r.error is None
    rep = r.latest()
    assert rep.ok and r.pps() > 20 and r.rejected == 0
    assert np.abs(r.rings["orig"].snapshot()).max() > 1000
    assert np.array_equal(r.rings["orig"].snapshot(), r.rings["dec"].snapshot())
    r.stop()
    assert r.state == "stopped"


def test_runner_playback_toggle_and_jitter_stats():
    r = AudioRunner(ToneCapture(16000), sd_module=FakeSD())
    r.start()
    assert wait_for(lambda: r.state == "running")
    r.set_playback(True)
    assert r.playback_error is None and r.jitter_stats() is not None
    assert wait_for(lambda: r.jitter_stats()["depth"] > 0)
    r.set_playback(False)
    assert r.jitter_stats() is None
    r.stop()


def test_runner_playback_failure_does_not_stop_pipeline():
    r = AudioRunner(ToneCapture(16000), sd_module=FakeSD(bad_rates={16000}, message="Device unavailable"))
    r.start()
    assert wait_for(lambda: r.state == "running")
    r.set_playback(True)
    assert "in use" in r.playback_error
    time.sleep(0.2)
    assert r.state == "running"
    r.stop()


def test_runner_events_for_eve_preview():
    r = AudioRunner(ToneCapture(16000))
    r.start()
    assert wait_for(lambda: r.processed >= 5)
    r.loop.tamper_next(); r.loop.drop_next()
    assert wait_for(lambda: r.rejected >= 1 and r.dropped >= 1)
    ev = " | ".join(r.pop_events())
    assert "AUTHENTICATION FAILED" in ev and "PACKET DROPPED" in ev
    assert wait_for(lambda: r.latest().ok)      # recovers
    r.stop()


def test_runner_reports_missing_audio_library_or_device():
    r = AudioRunner(MicrophoneCapture(sd_module=FakeSD(bad_rates={16000, 48000, 44100}, message="Device unavailable")))
    r.start()
    assert wait_for(lambda: r.state == "error")
    assert "in use" in r.error
    r.stop()


class SilentCapture(ToneCapture):
    """Starts fine, then never delivers audio (simulates an unplugged device)."""
    def start(self, out): pass


def test_runner_detects_stalled_device():
    r = AudioRunner(SilentCapture(16000), stall_timeout=0.4)
    r.start()
    assert wait_for(lambda: r.state == "error")
    assert "stopped delivering" in r.error
    r.stop()



    