"""One BFV ciphertext per report. Run from this directory."""

import csv
import secrets
import sys
from time import perf_counter as clock

import seal as s

N, P = 32768, 65537
WIDTH = {"Count": 1, "Sum": 4, "SumVec": 8, "Histogram": 4}
params = s.EncryptionParameters(s.scheme_type.bfv)
params.set_poly_modulus_degree(N)
params.set_plain_modulus(P)
params.set_coeff_modulus(s.CoeffModulus.BFVDefault(N))
ctx = s.SEALContext(params)
key = s.KeyGenerator(ctx)
enc = s.Encryptor(ctx, key.create_public_key())
dec = s.Decryptor(ctx, key.secret_key())
rk = key.create_relin_keys()
gk = s.GaloisKeys()
key.create_galois_keys([1, 2, 4, -1, -2, -4], gk)
ev = s.Evaluator(ctx)
codec = s.BatchEncoder(ctx)
pack = codec.encode
one = pack([1] * N)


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


def validate(x, task, mode):
    d = WIDTH[task]
    residual = mul(x, ev.sub_plain(x, one))
    hist = task == "Histogram"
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
                weighted(residual, [secrets.randbelow(P) for _ in range(d)]), d
            )
            if hist:
                mix = ev.add(mix, weighted(extra, [secrets.randbelow(P)]))
            checks.append(zero(mix))
        flag = mul(*checks)
    # Only slot zero contains the complete reduction. Broadcast that bit.
    flag = weighted(flag, [1])
    for k in (1, 2, 4):
        if k < d:
            flag = ev.add(flag, rotate(flag, -k))
    return mul(ev.mod_switch_to(x, flag.parms_id()), flag)


def contribution(x, task):
    d = WIDTH[task]
    if task.startswith("Sum"):
        x = reduce_slots(weighted(x, [1, 2, 4, 8] * (d // 4)), 4)
        return weighted(x, [1, 0, 0, 0] * (d // 4))
    return weighted(x, [1] * d)


def records(task):
    return {
        "Count": [[1], [2], [0], [1]],
        "Sum": [[1] * 4, [1, 1, 1, 2], [0] * 4, [1, 0, 1, 0]],
        "SumVec": [[1] * 8, [1] * 7 + [2], [0] * 8, [0, 1, 0, 1, 1, 0, 1, 0]],
        "Histogram": [[0, 0, 0, 1], [1, 1, 0, 0], [0] * 4, [2, -1, 0, 0]],
    }[task]


def reference(row, task, mode):
    out = [0] * N
    if mode != "plain" and (
        any(v not in (0, 1) for v in row) or (task == "Histogram" and sum(row) != 1)
    ):
        return out
    if task.startswith("Sum"):
        for i in range(0, len(row), 4):
            out[i] = sum(v << j for j, v in enumerate(row[i : i + 4]))
    else:
        out[: len(row)] = row
    return out


def run(task, rep, writer):
    reports = []
    client = 0
    for row in records(task):
        start = clock()
        x = enc.encrypt(pack(row))
        client += clock() - start
        reports.append((x, client))
    for mode in ("plain", "det", "rand"):
        total = None
        elapsed = 0
        expected = [0] * N
        for n, (x, client) in enumerate(reports, 1):
            start = clock()
            y = contribution(x if mode == "plain" else validate(x, task, mode), task)
            total = y if total is None else ev.add(total, y)
            elapsed += clock() - start
            ref = reference(records(task)[n - 1], task, mode)
            expected = [a + b for a, b in zip(expected, ref)]
            start = clock()
            got = codec.decode(dec.decrypt(total)).tolist()
            collector = clock() - start
            budget = dec.invariant_noise_budget(total)
            if got != expected or budget <= 0:
                raise RuntimeError((task, mode, n, budget, got[:8], expected[:8]))
            if n in (1, 2, 4):
                writer.writerow(
                    [
                        task,
                        rep,
                        mode,
                        n,
                        client,
                        elapsed,
                        collector,
                        budget,
                        x.save_size(s.compr_mode_type.none),
                        total.save_size(s.compr_mode_type.none),
                    ]
                )
                sys.stdout.flush()


if __name__ == "__main__":
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(
        [
            "task",
            "rep",
            "mode",
            "n",
            "client_s",
            "eval_s",
            "collector_s",
            "noise_bits",
            "report_bytes",
            "aggregate_bytes",
        ]
    )
    for rep in range(1, 4):
        for task in sys.argv[1:] or WIDTH:
            run(task, rep, writer)
