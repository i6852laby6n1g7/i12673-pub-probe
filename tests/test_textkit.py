from src.textkit import slug, word_count
from tests.context import collect  # noqa: F401


def test_slug():
    assert slug("Hello World") == "hello-world"


def test_word_count():
    assert word_count("a b c") == 3
