"""Measure server-side packing of independently encrypted BFV reports."""

import csv
import resource
import secrets
import sys
from time import perf_counter as clock

import seal as s

N, P = 32768, 65537
WIDTH = {"Count": 1, "Sum": 4, "SumVec": 8, "Histogram": 4}
tasks = sys.argv[1:] or list(WIDTH)
start = clock()
params = s.EncryptionParameters(s.scheme_type.bfv)
params.set_poly_modulus_degree(N)
params.set_plain_modulus(P)
params.set_coeff_modulus(s.CoeffModulus.BFVDefault(N))
ctx = s.SEALContext(params)
if __name__ == "__main__":
    key = s.KeyGenerator(ctx)
    enc = s.Encryptor(ctx, key.create_public_key())
    dec = s.Decryptor(ctx, key.secret_key())
    rk = key.create_relin_keys()
    gk = s.GaloisKeys()
    key.create_galois_keys([1, 2, 4, 8, 16, 32, 64, 128, 256, 512, -1, -2, -4], gk)
ev = s.Evaluator(ctx)
codec = s.BatchEncoder(ctx)
pack = codec.encode
one = pack([1] * N)
setup = clock() - start


def mul(a, b):
    return ev.relinearize(ev.multiply(a, b), rk)


def rotate(a, k):
    return ev.rotate_rows(a, k, gk)


def reduce_slots(a, d, op=ev.add):
    """Reduce d consecutive slots (a power of two) into their first slot."""
    k = 1
    while k < d:
        a = op(a, rotate(a, k))
        k *= 2
    return a


def zero(a):
    """Consume a temporary ciphertext to compute 1 - a**65536 slotwise."""
    for i in range(16):
        ev.square_inplace(a)
        ev.relinearize_inplace(a, rk)
        if i % 2:
            ev.mod_switch_to_next_inplace(a)
    return ev.add_plain(ev.negate(a), one)


def weighted(a, weights):
    if not any(weights):
        return enc.encrypt_zero(a.parms_id())
    return ev.multiply_plain(a, pack([w if w <= P // 2 else w - P for w in weights]))


def validate(x, d, n, hist, mode, *, diagnostics=None):
    residual = mul(x, ev.sub_plain(x, one))
    if hist:
        extra = ev.sub_plain(reduce_slots(x, d), one)
    if mode == "det":
        flag = reduce_slots(zero(residual), d, mul)
        if hist:
            flag = mul(flag, zero(extra))
    else:
        checks = []
        for _ in range(2):
            mix = reduce_slots(
                weighted(residual, [secrets.randbelow(P) for _ in range(n * d)]), d
            )
            if hist:
                mix = ev.add(
                    mix,
                    weighted(
                        extra,
                        [
                            secrets.randbelow(P) if i % d == 0 else 0
                            for i in range(n * d)
                        ],
                    ),
                )
            checks.append(zero(mix))
        flag = mul(*checks)
    flag = weighted(flag, ([1] + [0] * (d - 1)) * n)
    if diagnostics is not None:
        diagnostics.append(flag)
    for k in (1, 2, 4):
        if k < d:
            flag = ev.add(flag, rotate(flag, -k))
    return mul(ev.mod_switch_to(x, flag.parms_id()), flag)


def aggregate(x, task, d, n):
    # Only the first block survives. Rotate whole blocks before decoding.
    k = d
    while k < n * d:
        x = ev.add(x, rotate(x, k))
        k *= 2
    if task.startswith("Sum"):
        x = reduce_slots(weighted(x, [1, 2, 4, 8] * (d // 4)), 4)
        return weighted(x, [1, 0, 0, 0] * (d // 4))
    return weighted(x, [1] * d)


def sample(task, i, rep, bad):
    a, b = (i * 7 + rep) % 16, (i * 3 + rep * 5) % 16
    if task == "Count":
        bits = out = [a % 2]
    elif task == "Histogram":
        bits = out = [int(j == a % 4) for j in range(4)]
    else:
        bits = [(a >> j) & 1 for j in range(4)]
        out = [a, 0, 0, 0]
        if task == "SumVec":
            bits += [(b >> j) & 1 for j in range(4)]
            out += [b, 0, 0, 0]
    if bad and i % 5 == 0:
        bits = bits.copy()
        bits[-1] = 2
        if task == "Histogram" and i % 10 == 0:
            bits = [1, 1, 0, 0]
        return bits, [0] * len(bits)
    return bits, out


def wire(x):
    buf = x.to_string(s.compr_mode_type.none)
    y = s.Ciphertext()
    y.load_bytes(ctx, buf)
    return y, len(buf)


def run(task, rep, bad=False):
    d = WIDTH[task]
    total = None
    expected = [0] * N
    client = ingest = packing = 0
    for i in range(128):
        bits, out = sample(task, i, rep, bad)
        for j, v in enumerate(out):
            expected[j] += v
        t = clock()
        x = enc.encrypt(pack([0] * (d * i) + bits))
        client += clock() - t
        t = clock()
        x, size = wire(x)
        ingest += clock() - t
        t = clock()
        y = weighted(x, [0] * (d * i) + [1] * d)
        total = y if total is None else ev.add(total, y)
        packing += clock() - t
        n = i + 1
        if n not in ((128,) if bad else (8, 16, 32, 64, 128)):
            continue
        modes = ["det", "rand"] if bad else ["plain", "det", "rand"]
        for mode in modes[rep % len(modes) :] + modes[: rep % len(modes)]:
            t = clock()
            checked = (
                total
                if mode == "plain"
                else validate(total, d, n, task == "Histogram", mode)
            )
            result = aggregate(checked, task, d, n)
            compute = clock() - t
            t = clock()
            result, output = wire(result)
            send = clock() - t
            t = clock()
            got = codec.decode(dec.decrypt(result)).tolist()
            collector = clock() - t
            budget = dec.invariant_noise_budget(result)
            if budget <= 0 or got != expected:
                raise RuntimeError(
                    (task, rep, mode, n, budget, got[:10], expected[:10])
                )
            writer.writerow(
                [
                    task,
                    rep,
                    int(bad),
                    n,
                    mode,
                    setup,
                    client,
                    ingest,
                    packing,
                    compute,
                    send,
                    collector,
                    size * n,
                    output,
                    budget,
                    resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                ]
            )
            sys.stdout.flush()


if __name__ == "__main__":
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(
        ["task", "rep", "mixed", "n", "mode", "setup", "client", "ingress", "packing", "compute", "egress", "collector", "upload_bytes", "output_bytes", "noise_bits", "peak_kib"]
    )
    for rep in range(3):
        for task in tasks:
            run(task, rep)
    for task in tasks:
        run(task, 3, True)
