from math import sqrt


def rate(k, n):
    if not n:
        return dict(numerator=k, denominator=n, value=None)
    p = k / n
    z = 1.959964
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    d = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return dict(
        numerator=k, denominator=n, value=p, wilson95=[max(0, c - d), min(1, c + d)]
    )


def evaluate(rows, population=5):
    pairs = [(set(r["truth"]), set(r["selected"])) for r in rows]
    pos = [(a, b) for a, b in pairs if a]
    neg = [b for a, b in pairs if not a]
    tp = sum(len(a & b) for a, b in pairs)
    fp = sum(len(b - a) for a, b in pairs)
    fn = sum(len(a - b) for a, b in pairs)
    return dict(
        precision=rate(tp, tp + fp),
        recall=rate(tp, tp + fn),
        F1=dict(
            value=2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
            numerator=2 * tp,
            denominator=2 * tp + fp + fn,
        ),
        false_positive=rate(sum(bool(b) for b in neg), len(neg)),
        false_negative=rate(fn, tp + fn),
        false_accusation=rate(fp, sum(population - len(a) for a, b in pairs)),
        family_wise=rate(sum(bool(b - a) for a, b in pairs), len(rows)),
        exact=rate(sum(a == b for a, b in pos), len(pos)),
        at_least_one=rate(sum(bool(a & b) for a, b in pos), len(pos)),
        inconclusive=rate(
            sum(
                r["outcome"] in ("INCONCLUSIVE", "INSUFFICIENT_FINGERPRINT_DATA")
                for r in rows
            ),
            len(rows),
        ),
        correct_rejection=rate(sum(not b for b in neg), len(neg)),
    )
