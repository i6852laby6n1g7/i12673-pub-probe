from src.wordkit import first_word, last_word


def test_first_word():
    assert first_word("alpha beta") == "alpha"


def test_last_word():
    assert last_word("alpha beta") == "beta"
