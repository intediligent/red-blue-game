import pytest

from redblue.scoring import (
    availability_penalty,
    match_total,
    settle_round,
    winner,
)


def test_availability_penalty_examples():
    assert availability_penalty(1.0, target=0.99, max_penalty=200) == 0
    assert availability_penalty(0.99, target=0.99, max_penalty=200) == 0
    assert availability_penalty(0.96, target=0.99, max_penalty=200) == pytest.approx(6.060606, abs=1e-5)
    assert availability_penalty(0.0, target=0.99, max_penalty=200) == 200
    assert availability_penalty(None, target=0.99, max_penalty=200) == 0


def test_settle_round_v13_examples():
    s = settle_round(1, red_score=30, availability=0.96, target=0.99, max_penalty=200)
    assert s.availability_penalty == pytest.approx(6.060606, abs=1e-5)
    assert s.blue_score == pytest.approx(63.939394, abs=1e-5)
    # No 0 floor; theoretical extreme floor is -200.
    s2 = settle_round(2, red_score=100, availability=0.0, target=0.99, max_penalty=200)
    assert s2.blue_score == -200
    # With no flags and full outage: 100 - 0 - 200 = -100.
    s3 = settle_round(3, red_score=0, availability=0.0, target=0.99, max_penalty=200)
    assert s3.blue_score == -100


def test_invalid_availability_sample_has_no_penalty_but_marks_invalid():
    s = settle_round(
        1,
        red_score=20,
        availability=0.0,
        availability_total=2,
        availability_valid=False,
        target=0.99,
        max_penalty=200,
    )
    assert s.availability_penalty == 0
    assert s.blue_score == 80
    assert s.availability_valid is False
    assert s.availability == 0.0


def test_match_total_and_winner():
    rounds = [
        settle_round(1, red_score=100, availability=1.0),
        settle_round(2, red_score=0, availability=1.0),
    ]
    t = match_total(rounds)
    assert t == {"red": 100.0, "blue": 100.0}
    assert winner(t["red"], t["blue"]) == "draw"
    assert winner(101, 100) == "red"
    assert winner(99, 100) == "blue"
