def slug(text):
    return "-".join(text.lower().split())


def word_count(text):
    return len(text.split())


def head_token(text):
    parts = text.split()
    return parts[0] if parts else ""
