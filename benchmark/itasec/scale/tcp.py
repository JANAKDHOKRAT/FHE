"""Local three-process BFV integration test. Never bind a public interface."""

import csv
import multiprocessing as mp
import resource
import socket
import struct
import sys
import tempfile
from pathlib import Path
from time import perf_counter as clock

import seal as s

import packed as p

SUSTAINED = "--sustained" in sys.argv
NREPORTS = 1024 if SUSTAINED else 128
REPEATS = 10 if SUSTAINED else 3


def mixed(rep):
    return not SUSTAINED or rep % 2 == 1


def pair():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        tx = socket.create_connection(listener.getsockname(), timeout=300)
        rx, _ = listener.accept()
        rx.settimeout(300)
        return tx, rx


def send(sock, x):
    data = x.to_string(s.compr_mode_type.none)
    sock.sendall(struct.pack("!I", len(data)))
    sock.sendall(data)
    return len(data) + 4


def read_exact(sock, n):
    buf = bytearray(n)
    view = memoryview(buf)
    while view:
        count = sock.recv_into(view)
        if not count:
            raise EOFError("truncated frame")
        view = view[count:]
    return bytes(buf)


def receive(sock):
    (n,) = struct.unpack("!I", read_exact(sock, 4))
    if not 0 < n <= 8 * 1024 * 1024:
        raise ValueError(n)
    x = s.Ciphertext()
    x.load_bytes(p.ctx, read_exact(sock, n))
    return x


def peak():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def client(folder, tx, channel):
    tx.settimeout(300)
    pk = s.PublicKey()
    pk.load(p.ctx, str(folder / "public"))
    encryptor = s.Encryptor(p.ctx, pk)
    channel.send("ready")
    for rep in range(REPEATS):
        if channel.recv() != rep:
            raise RuntimeError("wrong batch")
        t = clock()
        upload = 0
        for i in range(NREPORTS):
            bits, _ = p.sample("SumVec", i, rep, mixed(rep))
            upload += send(tx, encryptor.encrypt(p.pack([0] * (8 * i) + bits)))
        channel.send((clock() - t, upload, peak()))


def evaluator(folder, rx, tx, channel):
    rx.settimeout(300)
    tx.settimeout(300)
    p.rk = s.RelinKeys()
    p.gk = s.GaloisKeys()
    p.rk.load(p.ctx, str(folder / "relin"))
    p.gk.load(p.ctx, str(folder / "rot"))
    channel.send("ready")
    for _ in range(REPEATS):
        total = None
        for i in range(NREPORTS):
            x = receive(rx)
            y = p.weighted(x, [0] * (8 * i) + [1] * 8)
            total = y if total is None else p.ev.add(total, y)
        t = clock()
        result = p.aggregate(
            p.validate(total, 8, NREPORTS, False, "det"), "SumVec", 8, NREPORTS
        )
        compute = clock() - t
        output = send(tx, result)
        channel.send((compute, output, peak()))


def main(folder):
    t = clock()
    key = s.KeyGenerator(p.ctx)
    decrypt = s.Decryptor(p.ctx, key.secret_key())
    key.create_public_key().save(str(folder / "public"))
    key.create_relin_keys().save(str(folder / "relin"))
    gk = s.GaloisKeys()
    steps = [1 << j for j in range((8 * NREPORTS).bit_length() - 1)]
    key.create_galois_keys(steps + [-1, -2, -4], gk)
    gk.save(str(folder / "rot"))
    del gk
    sizes = [(folder / k).stat().st_size for k in ("public", "relin", "rot")]
    ctx = mp.get_context("spawn")
    a, b = pair()
    c, d = pair()
    left, cl = ctx.Pipe()
    right, ev = ctx.Pipe()
    workers = [
        ctx.Process(target=client, args=(folder, a, cl)),
        ctx.Process(target=evaluator, args=(folder, b, c, ev)),
    ]
    for w in workers:
        w.start()
    for handle in (a, b, c, cl, ev):
        handle.close()
    try:
        if left.recv() != "ready" or right.recv() != "ready":
            raise RuntimeError("startup")
        setup = clock() - t
        out = csv.writer(sys.stdout, lineterminator="\n")
        out.writerow(
            ["rep", "setup_s", "public_bytes", "relin_bytes", "rotation_bytes", "elapsed_s", "client_send_s", "upload_bytes", "client_kib", "validate_reduce_s", "output_bytes", "server_kib", "collector_kib", "noise_bits", "sum0", "sum1"] + (["n", "invalid", "stream_s"] if SUSTAINED else [])
        )
        stream_start = clock()
        for rep in range(REPEATS):
            # Independent integer oracle. In mixed batches every fifth report contains a 2.
            expected = [0] * p.N
            for i in range(NREPORTS):
                if not mixed(rep) or i % 5:
                    expected[0] += (i * 7 + rep) % 16
                    expected[4] += (i * 3 + rep * 5) % 16
            t = clock()
            left.send(rep)
            result = receive(d)
            got = p.codec.decode(decrypt.decrypt(result)).tolist()
            elapsed = clock() - t
            noise = decrypt.invariant_noise_budget(result)
            if got != expected or noise <= 0:
                raise RuntimeError((noise, got[:8], expected[:8]))
            out.writerow(
                [
                    rep,
                    setup,
                    *sizes,
                    elapsed,
                    *left.recv(),
                    *right.recv(),
                    peak(),
                    noise,
                    got[0],
                    got[4],
                    *([NREPORTS, (NREPORTS + 4) // 5 if mixed(rep) else 0, clock() - stream_start] if SUSTAINED else []),
                ]
            )
            sys.stdout.flush()
        for w in workers:
            w.join()
            if w.exitcode:
                raise RuntimeError(w.exitcode)
    finally:
        for w in workers:
            if w.is_alive():
                w.terminate()
            w.join()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as path:
        main(Path(path))
