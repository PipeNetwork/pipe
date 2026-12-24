#!/usr/bin/env python3
"""How often can an observer of the chain link a withdrawal to the deposit it came from?

Deposits and withdrawals show their amount and time; only the link between them is hidden. This
simulates a pool in which everybody waits for at least WAIT transfers before withdrawing, and an
observer who knows that habit, weighs every earlier deposit by how well its age and amount fit, and
names the likeliest one. The numbers are optimistic about users and about the observer alike: real
users reuse addresses and withdraw at telling moments, and a real observer may combine withdrawals.

They back MIN_TRANSFERS_BEFORE_SPEND in src/privacy.rs. Run: python3 scripts/privacy-pool-sim.py
"""
import argparse
import math
import random

DENOMINATIONS = range(10)  # powers of two: 1, 2, 4, ... in some unit
SAME_AMOUNT = 0.7  # share of users who withdraw exactly what they deposited


def chance_of_amount(deposit, withdrawal):
    """P(withdrawal amount | deposit amount), both as exponents of two."""
    if withdrawal > deposit:
        return 0.0
    if deposit == 0:
        return 1.0
    return SAME_AMOUNT if withdrawal == deposit else (1 - SAME_AMOUNT) / deposit


def simulate(wait, trials, rng):
    """Returns the observer's hit rate for equal and for different amounts, and the mean number of
    deposits that remain about as likely as the right one (2^entropy)."""
    spread = max(5.0, wait / 2)  # beyond `wait`, users wait this much longer on average
    horizon = int(wait + 12 * spread) + 1
    hits = {True: 0, False: 0}
    count = {True: 0, False: 0}
    candidates = 0.0
    for _ in range(trials):
        age = wait + rng.expovariate(1 / spread)
        own = min(max(round(rng.gauss(5, 1.8)), 0), DENOMINATIONS[-1])
        same = own == 0 or rng.random() < SAME_AMOUNT
        amount = own if same else rng.randrange(own)
        weight = lambda a, d: math.exp(-(a - wait) / spread) * chance_of_amount(d, amount)
        right = weight(age, own)
        others = []
        for a in range(horizon):
            # Roughly two of five transfers are deposits.
            if a >= wait and rng.random() < 0.4:
                d = min(max(round(rng.gauss(5, 1.8)), 0), DENOMINATIONS[-1])
                w = weight(a, d)
                if w > 0:
                    others.append(w)
        hits[same] += right > max(others, default=0.0)
        count[same] += 1
        total = right + sum(others)
        candidates += 2 ** -sum(w / total * math.log2(w / total) for w in [right, *others])
    return hits[True] / count[True], hits[False] / count[False], candidates / trials


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--trials", type=int, default=4000)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    print("transfers waited | linked, same amount | linked, other amount | effective crowd")
    for wait in (0, 10, 30, 100, 300):
        same, other, crowd = simulate(wait, args.trials, rng)
        print(f"{wait:16} | {same:19.1%} | {other:20.1%} | {crowd:15.1f}")


if __name__ == "__main__":
    main()
