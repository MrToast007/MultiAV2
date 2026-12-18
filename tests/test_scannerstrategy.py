from multiav.scannerstrategy import ScannerStrategy


def make_strategy():
    # skip __init__: it checks for a running docker daemon
    strategy = ScannerStrategy.__new__(ScannerStrategy)
    strategy._event_subscribers = dict()
    return strategy


def test_handlers_for_different_files_should_not_overwrite_each_other():
    strategy = make_strategy()
    calls = []
    strategy.on("pre", "/tmp/malware/a", lambda engine, path: calls.append(("a", path)))
    strategy.on("pre", "/tmp/malware/b", lambda engine, path: calls.append(("b", path)))

    strategy._rise_event("pre", "/tmp/malware/a", None, "/tmp/malware/a")
    strategy._rise_event("pre", "/tmp/malware/b", None, "/tmp/malware/b")

    assert calls == [("a", "/tmp/malware/a"), ("b", "/tmp/malware/b")]


def test_unsubscribe_should_remove_handler_and_empty_entries():
    strategy = make_strategy()

    def handler(engine, path):
        return None

    strategy.on("pre", "/tmp/malware/a", handler)
    strategy.unsubscribe_event_handler("pre", "/tmp/malware/a", handler)

    assert strategy._event_subscribers == {"pre": {}}
