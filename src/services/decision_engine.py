"""Monte Carlo max-score threshold for an independent null, not a physical guarantee."""

import math
from functools import lru_cache

import numpy as np

from src.fingerprint.tardos import scores


@lru_cache(maxsize=32)
def calibrate(population, length, coalition, alpha=0.05, trials=399):
    if not 0 < alpha < 1 or population * length > 150000:
        raise ValueError("Invalid target or calibration budget exceeded")
    rank = math.ceil((trials + 1) * (1 - alpha))
    if rank > trials:
        return None
    rng = np.random.default_rng(26237)
    a = math.asin(math.sqrt(1 / (10 * coalition)))
    maxima = []
    for i in range(trials):
        p = np.sin(rng.uniform(a, math.pi / 2 - a, length)) ** 2
        innocent = rng.random((population, length)) < p
        y = rng.choice([-1.0, 1.0], length)
        maxima.append(
            float(((innocent - p) * (y / np.sqrt(length * p * (1 - p)))).sum(1).max())
        )
    return sorted(maxima)[rank - 1]


def decide(book, symbols, marker, alpha=0.05, minimum=64, trials=399):
    count = int(np.sum(np.asarray(symbols) >= 0))
    scores_by_id = scores(book, symbols)
    threshold = calibrate(
        len(scores_by_id), max(1, count), book["coalition"], alpha, trials
    )
    selected = []
    if not marker or count < minimum:
        outcome = "INSUFFICIENT_FINGERPRINT_DATA"
    elif threshold is None:
        outcome = "INCONCLUSIVE"
    else:
        selected = [k for k, s in scores_by_id.items() if s > threshold]
        outcome = "NO_RELIABLE_MATCH"
        if selected:
            outcome = "MULTIPLE_CANDIDATES" if len(selected) > 1 else "MATCHED_COPY"
            if len(selected) == len(scores_by_id) and len(selected) > 1:
                outcome = "INCONCLUSIVE"
                selected = []
    return dict(
        outcome=outcome,
        selected=selected,
        scores=scores_by_id,
        threshold=threshold,
        recovered=count,
        erased=len(symbols) - count,
        alpha=alpha,
        calibration_trials=trials,
        calibration="Independent code simulation"
        if threshold is not None
        else "EXPERIMENTAL – INSUFFICIENT CALIBRATION",
    )
