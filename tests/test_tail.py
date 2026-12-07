from src.wordkit import tail_token


def test_tail_token():
    assert tail_token("alpha beta") == "beta"
    assert tail_token("") == ""
