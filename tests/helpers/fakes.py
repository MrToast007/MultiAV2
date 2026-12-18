"""Test doubles for the docker abstraction (boundary: shell commands)."""
from multiav.safeconfigparserextended import SafeConfigParserExtended


def make_config(text=""):
    parser = SafeConfigParserExtended()
    parser.optionxform = str
    parser.read_string(text)
    return parser


class FakeMachine:
    """Records commands and replays canned outputs instead of running docker."""

    def __init__(self, outputs=None, max_scans_per_container=1):
        self.id = "fake-machine"
        self.max_scans_per_container = max_scans_per_container
        self.outputs = list(outputs or [])
        self.commands = []

    def execute_command(self, command, **_kwargs):
        self.commands.append(command)
        if self.outputs:
            return self.outputs.pop(0)
        return ""


class FakeContainer:
    def __init__(self, machine, run_and_scan_prefix="docker run scan"):
        self.id = "fake-container"
        self.machine = machine
        self.prefix = run_and_scan_prefix

    def get_run_and_scan_command(self, file_to_scan):
        return "{0} {1}".format(self.prefix, file_to_scan)
