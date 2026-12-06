# CPTS 327 Final Project: CPA Security and Nonce Management

Mason Nagel, WSU ID 11893467

This code plays the IND-CPA game against the PRF-based scheme from Lecture 9,
Enc_k(m) = (r, F_k(r) XOR m), and measures how often a pad-reuse attacker wins
under five ways of picking the nonce r.

## Files

- `cpa_sim.py` runs the scheme, the attacker, and the game. It writes
  `results.csv`, `summary.csv`, `birthday.csv`, and `run_log.txt`.
- `plot_results.py` reads those CSV files and draws `fig1` through `fig4`.

## Requirements

- Python 3.9 or newer (the saved results were made with Python 3.13.18)
- matplotlib (`pip install matplotlib`)

Everything else (hmac, hashlib, secrets, random, csv, multiprocessing) is in
the standard library.

## How to run

From the `code` folder:

```
python cpa_sim.py
python plot_results.py
```

Output goes to `../results` by default.

Options for `cpa_sim.py`:

| Flag | Default | Meaning |
|---|---|---|
| `--trials` | 2000 | trials per (setup, q) cell |
| `--seed` | 327 | master seed for all nonce draws, hidden bits, and attacker coin flips |
| `--out` | `../results` | output folder |
| `--workers` | number of CPU cores | worker processes |

The full run is 5 setups x 7 q values x 2000 trials. It took 208 seconds on
2 cores. Most of that time is the q = 10000 cells, which make 10,000 HMAC
calls per trial. A run with `--trials 200` takes about 20 seconds and is the
one to use for a live demo.

## Reproducibility

- The master seed is 327. Each cell gets its own seed, derived as the first
  8 bytes of SHA-256("327|setup|q"). The cell seed is saved in every row of
  `results.csv`.
- The challenger and the attacker use separate `random.Random` objects, so the
  attacker never sees the challenger's coins.
- Every trial uses a fresh 32-byte key from `secrets.token_bytes`. The keys are
  not reproducible on purpose. They also do not change the outcome: a hit is
  decided only by the nonces, and a miss falls back to the attacker's seeded
  coin flip. Running the script again with seed 327 gives the same
  `summary.csv`.

## What the columns mean

`results.csv`: setup, N (nonce space size, blank for counters), q, trial,
seed, b (hidden bit), guess, hit (1 if the challenge nonce was already queried),
win (1 if guess = b).

`summary.csv`: per cell, the hit and win counts, measured win rate, predicted
win rate 1/2 + P(hit)/2, and the 95 percent Wilson confidence interval.

`birthday.csv`: how often any two of q random nonces collided, next to
1 - exp(-q(q-1)/2N).
