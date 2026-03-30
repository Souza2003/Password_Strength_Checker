from checker import analyse_password, calculate_entropy, detect_patterns

def test_entropy():
    assert calculate_entropy("a" * 8) < 45        # only lowercase
    assert calculate_entropy("Abc123!@") > 40      # mixed charset
    assert calculate_entropy("") == 0.0

def test_patterns():
    assert detect_patterns("aaabbb")      # repeated chars
    assert detect_patterns("abc123")      # sequential
    assert detect_patterns("P@ssw0rd")    # leet common word
    assert detect_patterns("qwerty")      # keyboard walk
    assert detect_patterns("XkQm9#vL") == []  # no patterns

def test_score_range():
    for pw in ["a", "password", "Correct-Horse-Battery-Staple-99!", "abc"]:
        r = analyse_password(pw, check_breach=False)
        assert 0 <= r["score"] <= 100

def test_very_strong():
    r = analyse_password("X7#mKpQz!vNw2$Lj", check_breach=False)
    assert r["score"] >= 60

def test_very_weak():
    r = analyse_password("abc", check_breach=False)
    assert r["score"] < 30

if __name__ == "__main__":
    tests = [test_entropy, test_patterns, test_score_range, test_very_strong, test_very_weak]
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
        except AssertionError as e:
            print(f"  FAIL  {t.__name__}: {e}")