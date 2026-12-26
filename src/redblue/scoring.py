"""Pure scoring functions for the v1.3 rules.

Each round:
    R_r in [0, 100]  from accepted dynamic flags.
    A_r = 200 * max(0, 1 - avail_r / s), capped naturally at 200.
    B_r = 100 - R_r - A_r  (no 0 floor).
The match score is the sum over rounds.
"""

from __future__ import annotations

from .models import RoundSettlement

ROUND_SCORE_MAX = 100.0
BLUE_ROUND_BASE = 100.0
AVAILABILITY_PENALTY_MAX = 200.0


def availability_penalty(
    availability: float | None,
    *,
    target: float = 0.99,
    max_penalty: float = AVAILABILITY_PENALTY_MAX,
) -> float:
    """Return A_r for a round.

    ``availability`` is the fraction of successful legitimate requests in
    [0, 1]. ``None`` (no valid sample) produces no deduction and must be
    surfaced separately via ``RoundSettlement.availability_valid``.
    """

    if availability is None:
        return 0.0
    if target <= 0:
        raise ValueError("availability target must be positive")
    a = availability
    return max_penalty * max(0.0, 1.0 - a / target)


def settle_round(
    round_number: int,
    *,
    red_score: float,
    availability: float | None,
    availability_success: int = 0,
    availability_total: int = 0,
    availability_valid: bool = True,
    target: float = 0.99,
    max_penalty: float = AVAILABILITY_PENALTY_MAX,
    accepted_flag_count: int = 0,
) -> RoundSettlement:
    """Settle one round using the confirmed v1.3 formulas."""

    if not (0 <= red_score <= ROUND_SCORE_MAX):
        raise ValueError(f"red_score must be in [0, {ROUND_SCORE_MAX}]")
    if availability is not None and not (0.0 <= availability <= 1.0):
        raise ValueError("availability must be in [0, 1]")
    if availability_total and availability_success > availability_total:
        raise ValueError("availability_success cannot exceed availability_total")

    # A low-sample round is marked invalid and contributes no availability
    # penalty; the flag score still settles normally.
    a = availability_penalty(
        availability if availability_valid else None,
        target=target,
        max_penalty=max_penalty,
    )
    b = BLUE_ROUND_BASE - red_score - a
    return RoundSettlement(
        round_number=round_number,
        red_score=float(red_score),
        blue_score=float(b),
        availability=availability,
        availability_penalty=float(a),
        availability_success=availability_success,
        availability_total=availability_total,
        availability_valid=availability_valid,
        accepted_flag_count=accepted_flag_count,
        blue_base=BLUE_ROUND_BASE,
    )


def match_total(rounds: list[RoundSettlement]) -> dict[str, float]:
    return {
        "red": float(sum(r.red_score for r in rounds)),
        "blue": float(sum(r.blue_score for r in rounds)),
    }


def winner(red_total: float, blue_total: float) -> str:
    if red_total > blue_total:
        return "red"
    if blue_total > red_total:
        return "blue"
    return "draw"
