"""
cpa_sim.py
CPTS 327 Final Project: CPA security and nonce management
Mason Nagel

This script plays the IND-CPA game against the PRF-based scheme from
Lecture 9 (Katz and Lindell, Chapter 3):

    Enc_k(m) = (r, F_k(r) XOR m)

F is HMAC-SHA256 truncated to the message length. The only thing that
changes between experiments is how the nonce r is picked. There are five
nonce setups:

    rand8            r is uniform in [0, 2^8)
    rand16           r is uniform in [0, 2^16)
    rand32           r is uniform in [0, 2^32)
    counter          r = 0, 1, 2, ... and never resets
    counter_restart  r = 0 .. q-1, then the counter resets to 0 before the challenge

For every (setup, q) cell the script runs a fixed number of trials. Every
trial gets a fresh 32-byte key from the secrets module. The nonces, the
hidden bit b, and the attacker's coin flips come from random.Random
objects seeded from one master seed, so the whole run can be repeated
exactly.

Outputs (written to the results folder):
    results.csv   one row per trial
    summary.csv   one row per (setup, q) cell, with predicted rate and 95 percent CI
    birthday.csv  extra check: chance that ANY two nonces collide
    run_log.txt   command, Python version, seed, timestamp, runtime

Usage:
    python cpa_sim.py                      # full run, 2000 trials per cell
    python cpa_sim.py --trials 200         # quick run for a demo
    python cpa_sim.py --seed 327 --out ../results
"""

import argparse
import csv
import hashlib
import hmac
import math
import os
import platform
import random
import secrets
import sys
import time
from multiprocessing import Pool

# Experiment settings. These match the design table in the report.
MSG_LEN = 16                      # bytes per message
KEY_LEN = 32                      # bytes per HMAC key
SETUPS = ["rand8", "rand16", "rand32", "counter", "counter_restart"]
Q_VALUES = [1, 10, 50, 100, 500, 1000, 10000]
DEFAULT_TRIALS = 2000
DEFAULT_SEED = 327

# Size of the nonce space for each setup. The counters do not have a fixed
# range in the game, so N is left blank for them in the CSV files.
NONCE_SPACE = {"rand8": 2 ** 8, "rand16": 2 ** 16, "rand32": 2 ** 32,
               "counter": None, "counter_restart": None}


# ---------------------------------------------------------------------------
# The encryption scheme
# ---------------------------------------------------------------------------

def prf(key: bytes, r: int, length: int = MSG_LEN) -> bytes:
    """F_k(r): HMAC-SHA256 of the nonce (as 8 big-endian bytes), cut to length bytes.

    HMAC-SHA256 stands in for an ideal PRF. Truncating is fine because any
    prefix of a PRF output is still pseudorandom.
    """
    return hmac.digest(key, r.to_bytes(8, "big"), "sha256")[:length]


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings of the same length."""
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt(key: bytes, m: bytes, r: int):
    """Enc_k(m) with nonce r. Returns the ciphertext pair (r, F_k(r) XOR m)."""
    return r, xor_bytes(prf(key, r, len(m)), m)


def decrypt(key: bytes, r: int, c: bytes) -> bytes:
    """Dec_k(r, c) = F_k(r) XOR c. Used only in the self-test below."""
    return xor_bytes(prf(key, r, len(c)), c)


# ---------------------------------------------------------------------------
# Nonce sources
# ---------------------------------------------------------------------------

class NonceSource:
    """Hands out the nonce for each encryption the challenger performs.

    The challenger calls next() once per oracle query and once for the
    challenge. For counter_restart the reset happens right after the q-th
    query, so the challenge is the first message after the reset.
    """

    def __init__(self, setup: str, q: int, rng: random.Random):
        self.setup = setup
        self.q = q
        self.rng = rng
        self.count = 0          # how many nonces have been handed out so far

    def next(self) -> int:
        if self.setup in ("rand8", "rand16", "rand32"):
            r = self.rng.randrange(NONCE_SPACE[self.setup])
        elif self.setup == "counter":
            r = self.count
        elif self.setup == "counter_restart":
            # Messages 0..q-1 use r = 0..q-1. Then the device "reboots" and
            # the counter starts at 0 again under the same key.
            r = self.count if self.count < self.q else self.count - self.q
        else:
            raise ValueError(f"unknown setup {self.setup}")
        self.count += 1
        return r


# ---------------------------------------------------------------------------
# The attacker
# ---------------------------------------------------------------------------

class PadReuseAttacker:
    """Attacker for the IND-CPA game that only exploits exact nonce repeats.

    Phase 1: ask the oracle to encrypt the all-zero message q times. Each
    answer (r, c) has c = F_k(r) XOR 0 = F_k(r), so the ciphertext IS the pad.
    Store r -> pad.

    Phase 2: submit m0 = 0^16 and m1 = 0xFF^16.

    Phase 3: if the challenge nonce r* is in the table, XOR the stored pad
    off the challenge and read the message directly. That guess is always
    right. If r* is new, the challenge looks uniformly random, so the
    attacker flips a coin.
    """

    def __init__(self, q: int, rng: random.Random):
        self.q = q
        self.rng = rng            # the attacker's own coins, separate from the challenger's
        self.pads = {}
        self.m0 = bytes(MSG_LEN)
        self.m1 = bytes([0xFF]) * MSG_LEN

    def query_phase(self, oracle):
        zeros = bytes(MSG_LEN)
        for _ in range(self.q):
            r, c = oracle(zeros)
            self.pads[r] = c

    def choose_messages(self):
        return self.m0, self.m1

    def guess(self, r_star: int, c_star: bytes):
        """Return (guess, hit). hit is True when r* was already in the table."""
        pad = self.pads.get(r_star)
        if pad is None:
            return self.rng.getrandbits(1), False
        m = xor_bytes(c_star, pad)
        return (0 if m == self.m0 else 1), True


# ---------------------------------------------------------------------------
# The game (test harness)
# ---------------------------------------------------------------------------

def play_one_trial(setup: str, q: int, chal_rng: random.Random, atk_rng: random.Random):
    """Run one IND-CPA game. Returns (b, guess, hit, win)."""
    key = secrets.token_bytes(KEY_LEN)           # fresh key every trial
    nonces = NonceSource(setup, q, chal_rng)

    def oracle(m: bytes):
        return encrypt(key, m, nonces.next())

    attacker = PadReuseAttacker(q, atk_rng)
    attacker.query_phase(oracle)
    m0, m1 = attacker.choose_messages()
    assert len(m0) == len(m1), "challenge messages must be the same length"

    b = chal_rng.getrandbits(1)                  # the challenger's secret bit
    r_star, c_star = encrypt(key, m1 if b else m0, nonces.next())

    guess, hit = attacker.guess(r_star, c_star)
    return b, guess, int(hit), int(guess == b)


def cell_seed(master_seed: int, setup: str, q: int) -> int:
    """Derive a per-cell seed from the master seed so each cell is reproducible on its own."""
    tag = f"{master_seed}|{setup}|{q}".encode()
    return int.from_bytes(hashlib.sha256(tag).digest()[:8], "big")


def run_cell(args):
    """Run every trial for one (setup, q) cell. Runs in a worker process."""
    setup, q, trials, master_seed = args
    seed = cell_seed(master_seed, setup, q)
    chal_rng = random.Random(seed)
    atk_rng = random.Random(seed ^ 0x5A5A5A5A5A5A5A5A)   # attacker gets different coins
    rows = []
    for t in range(trials):
        b, guess, hit, win = play_one_trial(setup, q, chal_rng, atk_rng)
        rows.append([setup, NONCE_SPACE[setup] or "", q, t, seed, b, guess, hit, win])
    return setup, q, seed, rows


# ---------------------------------------------------------------------------
# Predictions and statistics
# ---------------------------------------------------------------------------

def predicted_hit(setup: str, q: int) -> float:
    """P(challenge nonce was already used) from the analysis section."""
    if setup == "counter":
        return 0.0
    if setup == "counter_restart":
        return 1.0 if q >= 1 else 0.0
    n = NONCE_SPACE[setup]
    return 1.0 - (1.0 - 1.0 / n) ** q


def predicted_win(setup: str, q: int) -> float:
    """P(win) = P(hit) * 1 + (1 - P(hit)) * 1/2 = 1/2 + P(hit)/2."""
    return 0.5 + predicted_hit(setup, q) / 2.0


def wilson_ci(wins: int, n: int, z: float = 1.96):
    """95 percent Wilson score interval. Better than the plain normal interval
    when the rate sits at 0 or 1, which happens for counter_restart."""
    if n == 0:
        return 0.0, 1.0
    p = wins / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, center - half), min(1.0, center + half)


# ---------------------------------------------------------------------------
# Extra: birthday check (any pair of nonces colliding, not just the challenge)
# ---------------------------------------------------------------------------

def birthday_experiment(master_seed: int, trials: int):
    """Measure how often ANY two of q random nonces collide, for small and medium N.

    This does not need encryption at all, only the nonce draws, so it runs fast.
    """
    rows = []
    rng = random.Random(cell_seed(master_seed, "birthday", 0))
    plan = {2 ** 8: [5, 10, 19, 30, 50],
            2 ** 16: [50, 100, 302, 500, 1000],
            2 ** 24: [1000, 2000, 4823, 8000]}
    for n, qs in plan.items():
        for q in qs:
            hits = 0
            for _ in range(trials):
                seen = set()
                for _ in range(q):
                    r = rng.randrange(n)
                    if r in seen:
                        hits += 1
                        break
                    seen.add(r)
            pred = 1 - math.exp(-q * (q - 1) / (2 * n))
            rows.append([int(math.log2(n)), n, q, trials, hits,
                         round(hits / trials, 4), round(pred, 4)])
    return rows


# ---------------------------------------------------------------------------
# Self-test and main
# ---------------------------------------------------------------------------

def self_test():
    """Quick sanity checks before the real run. Stops the script if anything is off."""
    key = secrets.token_bytes(KEY_LEN)
    m = b"attack at dawn!!"
    r, c = encrypt(key, m, 42)
    assert decrypt(key, r, c) == m, "decryption failed"
    # Encrypting zeros must return the pad itself.
    assert encrypt(key, bytes(MSG_LEN), 7)[1] == prf(key, 7), "zero message did not return the pad"
    # Two-time pad: c1 XOR c2 must equal m1 XOR m2 under the same nonce.
    m1, m2 = b"A" * 16, b"B" * 16
    assert xor_bytes(encrypt(key, m1, 5)[1], encrypt(key, m2, 5)[1]) == xor_bytes(m1, m2)


def main():
    parser = argparse.ArgumentParser(description="IND-CPA nonce experiment for CPTS 327")
    parser.add_argument("--trials", type=int, default=DEFAULT_TRIALS, help="trials per cell")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="master seed")
    parser.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                      "..", "results"))
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    self_test()
    start = time.time()

    jobs = [(s, q, args.trials, args.seed) for s in SETUPS for q in Q_VALUES]
    print(f"Running {len(jobs)} cells x {args.trials} trials with seed {args.seed} "
          f"on {args.workers} worker(s)...")
    with Pool(args.workers) as pool:
        cells = pool.map(run_cell, jobs)

    # results.csv: every trial
    with open(os.path.join(args.out, "results.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["setup", "N", "q", "trial", "seed", "b", "guess", "hit", "win"])
        for _, _, _, rows in cells:
            w.writerows(rows)

    # summary.csv: one line per cell
    summary = []
    for setup, q, seed, rows in cells:
        n = len(rows)
        hits = sum(r[7] for r in rows)
        wins = sum(r[8] for r in rows)
        lo, hi = wilson_ci(wins, n)
        summary.append([setup, NONCE_SPACE[setup] or "", q, n, hits, wins,
                        round(hits / n, 4), round(wins / n, 4),
                        round(predicted_win(setup, q), 4),
                        round(lo, 4), round(hi, 4), seed])
    with open(os.path.join(args.out, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["setup", "N", "q", "trials", "hits", "wins", "hit_rate",
                    "measured_win", "predicted_win", "ci_low", "ci_high", "cell_seed"])
        w.writerows(summary)

    # birthday.csv: extra pairwise-collision check
    bday = birthday_experiment(args.seed, args.trials)
    with open(os.path.join(args.out, "birthday.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bits", "N", "q", "trials", "collisions", "measured", "predicted"])
        w.writerows(bday)

    runtime = time.time() - start

    # Print the table so it shows up on screen during the video.
    print(f"\n{'setup':<16}{'q':>7}{'measured':>10}{'predicted':>11}{'95% CI':>18}")
    for s in summary:
        flag = "" if s[9] <= s[8] <= s[10] else "  <- outside CI"
        print(f"{s[0]:<16}{s[2]:>7}{s[7]:>10.3f}{s[8]:>11.3f}   [{s[9]:.3f}, {s[10]:.3f}]{flag}")
    inside = sum(1 for s in summary if s[9] <= s[8] <= s[10])
    print(f"\nPredicted value inside the 95% CI for {inside} of {len(summary)} cells.")
    print(f"Done in {runtime:.1f} s. Files written to {os.path.abspath(args.out)}")

    with open(os.path.join(args.out, "run_log.txt"), "w") as f:
        f.write(f"command: python {' '.join(sys.argv)}\n")
        f.write(f"python: {platform.python_version()} ({platform.system()} {platform.machine()})\n")
        f.write(f"master seed: {args.seed}\n")
        f.write(f"trials per cell: {args.trials}\n")
        f.write(f"setups: {', '.join(SETUPS)}\n")
        f.write(f"q values: {', '.join(map(str, Q_VALUES))}\n")
        f.write(f"message length: {MSG_LEN} bytes, key length: {KEY_LEN} bytes\n")
        f.write(f"PRF: HMAC-SHA256(key, r as 8 bytes) truncated to {MSG_LEN} bytes\n")
        f.write(f"workers: {args.workers}\n")
        f.write(f"timestamp: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n")
        f.write(f"runtime: {runtime:.1f} s\n")
        f.write(f"cells with predicted value inside 95% CI: {inside} of {len(summary)}\n")


if __name__ == "__main__":
    main()
