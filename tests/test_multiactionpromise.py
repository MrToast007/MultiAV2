from promise import Promise

from multiav.multiactionpromise import MultiActionPromise


class FakeEngine:
    def __init__(self, name, container_name):
        self.name = name
        self.container_name = container_name


def make_multi_action_promise():
    engines = [FakeEngine("ClamAV", "clamav"), FakeEngine("Avg", "avg")]
    promises = {engine: Promise() for engine in engines}
    return engines, promises, MultiActionPromise(promises)


def test_should_resolve_when_all_engines_resolved():
    engines, promises, multi = make_multi_action_promise()
    for promise in promises.values():
        promise.do_resolve("ok")

    assert multi.get(timeout=1) == "All done"


def test_should_reject_with_failed_engine_names():
    engines, promises, multi = make_multi_action_promise()
    promises[engines[0]].do_resolve("ok")
    promises[engines[1]].do_reject(Exception("boom"))

    assert multi.is_rejected
    assert "Avg" in str(multi.reason)


def test_should_stay_pending_until_all_engines_finished():
    engines, promises, multi = make_multi_action_promise()
    promises[engines[0]].do_resolve("ok")

    assert multi.is_pending


def test_get_engine_promise_should_accept_container_name_or_engine():
    engines, promises, multi = make_multi_action_promise()

    assert multi.get_engine_promise("clamav") is promises[engines[0]]
    assert multi.get_engine_promise(engines[1]) is promises[engines[1]]
