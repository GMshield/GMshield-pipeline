"""Runs the tests of a module side by side (in threads), for the modules whose tests spend their time in
child processes: the deploy scripts run against stub tools, one small process per tool call.

The pipeline runs this whole suite before it updates its own runner, within a time limit
(`gmshield_ci/pipeline.py`, `_self_update`); run one after another, those modules alone took most of it.

A module opts in with:

    def load_tests(loader, tests, pattern):
        return parallel.Suite(tests)

Its tests must not share anything: each makes its own temporary folder in `setUp`, and the module has no
class or module fixture (`setUpClass`, `setUpModule`), which this suite does not run.

Each test runs against a result of its own; what it reported is then handed to the real result in the
module's usual order, from the main thread. The output and the counts are those of a plain run.
"""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor

WORKERS = max(2, min(8, os.cpu_count() or 2))
_REPORTS = ("addSuccess", "addFailure", "addError", "addSkip", "addExpectedFailure", "addUnexpectedSuccess",
            "addSubTest")


class _Kept(unittest.TestResult):
    """Keeps what one test reported, to be replayed."""

    def __init__(self):
        super().__init__()
        self.reports = []


def _keep(name):
    def report(self, *args):
        self.reports.append((name, args))
    return report


for _name in _REPORTS:
    setattr(_Kept, _name, _keep(_name))


def _flat(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flat(item)
        else:
            yield item


def _run(test):
    kept = _Kept()
    test.run(kept)
    return kept


class Suite(unittest.TestSuite):
    def run(self, result, debug=False):
        tests = list(_flat(self))
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for test, kept in zip(tests, pool.map(_run, tests)):
                result.startTest(test)
                for name, args in kept.reports:
                    getattr(result, name)(*args)
                for _, seconds in kept.collectedDurations:     # for --durations
                    if hasattr(result, "addDuration"):
                        result.addDuration(test, seconds)
                result.stopTest(test)
        return result
