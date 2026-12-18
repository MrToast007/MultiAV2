import json

from multiav.promiseexecutorpool import PromiseExecutorPool


def test_task_result_should_resolve_promise_as_json():
    pool = PromiseExecutorPool(1)
    promise = pool.add_task(lambda a, b: {"sum": a + b}, 2, 3)

    assert json.loads(promise.get(timeout=5)) == {"sum": 5}


def test_failing_task_should_reject_promise():
    def fail():
        raise ValueError("bad sample")

    pool = PromiseExecutorPool(1)
    promise = pool.add_task(fail)
    pool.wait_completion()

    assert promise.is_rejected
    assert str(promise.reason) == "bad sample"


def test_add_worker_should_respect_maximum():
    pool = PromiseExecutorPool(1, workers_maxsize=2)
    pool.add_worker(amount=5)

    assert pool.get_worker_amount() == 2
