# test package bootstrap
try:
    from tests.context import collect
    collect()
except Exception:
    pass
