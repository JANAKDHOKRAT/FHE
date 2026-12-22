"""Synthetic subsidy queries. Amounts are integer thousands of euros."""

import csv
import itertools
import random
import sys
from time import perf_counter as clock

import seal as s

N = 16384
H = 4
PER = 2500
P = 65537


def cohort():
    rng = random.Random(4605)
    rows = [
        (
            rng.randrange(18, 96),
            rng.randrange(8, 81),
            int(rng.random() < 0.25),
            int(rng.random() < 0.15),
        )
        for _ in range(H * PER)
    ]
    # Include exact boundaries, both exclusion reasons and Q4-only cases.
    rows[:10] = [(a, 24, 1, 0) for a in (55, 56, 60, 61, 70, 80)] + [
        (65, 25, 1, 0),
        (65, 30, 1, 0),
        (65, 20, 0, 0),
        (65, 20, 1, 1),
    ]
    return rows


def reference(rows):
    def count(lo, hi, income):
        return sum(
            lo <= a < hi and y < income and d == 1 and sub == 0 for a, y, d, sub in rows
        )

    return [
        count(61, 128, 25),
        count(56, 128, 25),
        count(56, 61, 25),
        count(61, 70, 25),
        count(70, 80, 25),
        count(80, 128, 25),
        count(56, 128, 30),
    ]


def setup():
    global ev, enc, dec, codec, one, rk, gk, ctx
    params = s.EncryptionParameters(s.scheme_type.bfv)
    params.set_poly_modulus_degree(N)
    params.set_plain_modulus(P)
    params.set_coeff_modulus(s.CoeffModulus.BFVDefault(N))
    ctx = s.SEALContext(params)
    kg = s.KeyGenerator(ctx)
    enc = s.Encryptor(ctx, kg.create_public_key())
    dec = s.Decryptor(ctx, kg.secret_key())
    ev = s.Evaluator(ctx)
    rk = kg.create_relin_keys()
    gk = s.GaloisKeys()
    kg.create_galois_keys([1 << j for j in range(12)], gk)
    codec = s.BatchEncoder(ctx)
    one = codec.encode([1] * N)


def wire(x):
    buf = x.to_string(s.compr_mode_type.none)
    y = s.Ciphertext()
    y.load_bytes(ctx, buf)
    return y, len(buf)


def upload(rows):
    columns = []
    size = 0
    for start in range(0, len(rows), PER):
        chunk = rows[start : start + PER]
        encrypted = []
        for field in range(4):
            for bit in range(7 if field < 2 else 1):
                c, n = wire(
                    enc.encrypt(codec.encode([(r[field] >> bit) & 1 for r in chunk]))
                )
                encrypted.append(c)
                size += n
        columns.append(encrypted)
    return columns, size


def mul(a, b):
    return ev.relinearize(ev.multiply(a, b), rk)


def inv(a):
    return ev.add_plain(ev.negate(a), one)


def ge(bits, k):
    """Compare little-endian encrypted bits with a positive public integer."""
    j = (k & -k).bit_length() - 1
    acc = bits[j]
    for i in range(j + 1, len(bits)):
        b = bits[i]
        both = mul(b, acc)
        acc = both if (k >> i) & 1 else ev.sub(ev.add(b, acc), both)
    return acc


def evaluate(groups, query):
    sums = None
    for x in groups:
        a = x[:7]
        income = x[7:14]
        base = mul(mul(x[14], inv(x[15])), inv(ge(income, 30 if query == 4 else 25)))
        if query == 3:
            bounds = [ge(a, t) for t in (56, 61, 70, 80)]
            ages = [ev.sub(u, v) for u, v in itertools.pairwise(bounds)] + [bounds[-1]]
        else:
            ages = [ge(a, 61 if query == 1 else 56)]
        result = [mul(base, age) for age in ages]
        sums = result if sums is None else [ev.add(u, v) for u, v in zip(sums, result)]
    # Only the full row-prefix sum at slot zero may reach the collector.
    output = []
    for z in sums:
        for j in range(12):
            z = ev.add(z, ev.rotate_rows(z, 1 << j, gk))
        output.append(ev.multiply_plain(z, codec.encode([1])))
    return output


def main():
    rows = cohort()
    expected = reference(rows)
    with open("cohort.csv", "w", newline="") as f:
        csv.writer(f, lineterminator="\n").writerows(rows)
    start = clock()
    setup()
    setup_s = clock() - start
    w = csv.writer(sys.stdout, lineterminator="\n")
    w.writerow(
        [
            "rep",
            "query",
            "setup_s",
            "upload_s",
            "input_bytes",
            "eval_s",
            "collect_s",
            "output_bytes",
            "min_noise_bits",
            "result",
        ]
    )
    for rep in range(3):
        start = clock()
        groups, size = upload(rows)
        upload_s = clock() - start
        for query, want in enumerate(
            [expected[:1], expected[1:2], expected[2:6], expected[6:]], 1
        ):
            start = clock()
            out = evaluate(groups, query)
            eval_s = clock() - start
            start = clock()
            received = [wire(z) for z in out]
            got = [codec.decode(dec.decrypt(z)).tolist() for z, _ in received]
            collect_s = clock() - start
            noise = min(dec.invariant_noise_budget(z) for z, _ in received)
            if noise <= 0 or got != [[v] + [0] * (N - 1) for v in want]:
                raise RuntimeError((query, noise, want, [r[:3] for r in got]))
            w.writerow(
                [
                    rep,
                    query,
                    setup_s,
                    upload_s if query == 1 else 0,
                    size if query == 1 else 0,
                    eval_s,
                    collect_s,
                    sum(n for _, n in received),
                    noise,
                    " ".join(map(str, want)),
                ]
            )
            sys.stdout.flush()


if __name__ == "__main__":
    main()
