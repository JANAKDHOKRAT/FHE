"""Use the existing SEAL implementation on the exact shared C++ inputs."""

import csv
import sys
from pathlib import Path
from time import perf_counter as clock

import seal as s

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scale"))
start = clock()
import packed as p

kg = s.KeyGenerator(p.ctx)
p.enc = s.Encryptor(p.ctx, kg.create_public_key())
dec = s.Decryptor(p.ctx, kg.secret_key())
p.rk = kg.create_relin_keys()
p.gk = s.GaloisKeys()
kg.create_galois_keys([1, 2, 4, 8, 16, -1, -2, -4], p.gk)
setup = clock() - start
rotations = 0
rotate_orig = p.rotate


def rotate(a, k):
    global rotations
    rotations += 1
    return rotate_orig(a, k)


p.rotate = rotate


def digits(v):
    return " ".join(map(str, v))


def size(x):
    return len(x.to_string(s.compr_mode_type.none))


def run(task, rep, rows):
    global rotations
    d = p.WIDTH[task]
    hist = task == "Histogram"
    t = clock()
    reports = [p.enc.encrypt(p.pack([0] * (d * i) + x)) for i, x in enumerate(rows)]
    client = clock() - t
    payload = size(reports[0])
    for step in range(2):
        mode = "rand" if (step + rep) % 2 else "det"
        rotations = 0
        flags = []
        t = clock()
        total = None
        for i, report in enumerate(reports):
            y = p.weighted(report, [0] * (i * d) + [1] * d)
            total = y if i == 0 else p.ev.add(total, y)
        validated = p.validate(total, d, 4, hist, mode, diagnostics=flags)
        result = p.aggregate(validated, task, d, 4)
        elapsed = clock() - t
        t = clock()
        values = p.codec.decode(dec.decrypt(result)).tolist()
        stride = 4 if task.startswith("Sum") else 1
        got = values[:d:stride]
        collector = clock() - t
        verdict = p.codec.decode(dec.decrypt(flags[0])).tolist()[: 4 * d : d]
        want = [0] * p.N
        checks = []
        for x in rows:
            valid = all(v in [0, 1] for v in x) and (not hist or sum(x) == 1)
            checks.append(int(valid))
            if valid:
                for j, v in enumerate(x):
                    want[j // stride * stride] += v << (j % stride)
        if (
            checks != verdict
            or values != want
            or dec.invariant_noise_budget(result) <= 0
        ):
            raise RuntimeError((task, rep, mode, got, verdict))
        w.writerow(
            [
                "BFV-" + mode,
                task,
                rep,
                setup,
                client,
                elapsed,
                collector,
                payload,
                size(result),
                digits(verdict),
                digits(got),
                rotations,
            ]
        )
        sys.stdout.flush()


w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(
    ["scheme", "task", "rep", "setup_s", "client_s", "eval_s", "collector_s", "report_bytes", "output_bytes", "flags", "aggregate", "ops"]
)
with open("inputs.csv") as f:
    for name, r, *data in csv.reader(f):
        run(name, int(r), [list(map(int, x.split())) for x in data])
