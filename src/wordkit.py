def first_word(text):
    parts = text.split()
    return parts[0] if parts else ""


def last_word(text):
    parts = text.split()
    return parts[-1] if parts else ""


def tail_token(text):
    parts = text.split()
    return parts[-1] if parts else ""
