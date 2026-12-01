# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""CLI for the bundled saved-response demo."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn, TextIO

from fuzzy1337.demo import DemoFailure
from fuzzy1337.demo_saved_web import RunSavedWebScanCommand

__all__ = ["RunDemoCommands"]


class DemoArgumentParser(argparse.ArgumentParser):
    """Keep untrusted rejected argument values outside terminal and saved demo artifacts."""

    def Error(self, message: str) -> NoReturn:
        """Raise a fixed configuration category without reflecting argparse's raw diagnostic.

        Args:
            message: Untrusted parser diagnostic, deliberately excluded from output.

        Returns:
            This callback never returns; it raises the fixed configuration failure.
        """

        raise DemoFailure("configuration", 2)

    error = Error


def RunDemoCommands(
    arguments: Sequence[str], output: TextIO, *, json_output: bool = False,
) -> int:
    """Create the bundled saved-response demo.

    Args:
        arguments: The saved-web action and a new output root.
        output: Caller-owned terminal stream.
        json_output: Write one schema-v1 outcome instead of live presentation.

    Returns:
        Actual demo exit status, or two for malformed arguments and zero for local help.
    """

    parser = DemoArgumentParser(prog="1337 demo", add_help=False)
    parser.add_argument("action", choices=("saved-web",))
    parser.add_argument("output_root", type=Path)
    if "--help" in arguments or "-h" in arguments:
        parser.print_help(file=output)

        return 0

    try:
        options = parser.parse_args(arguments)

    except DemoFailure:
        if json_output:
            output.write(json.dumps({"schema_version": 1, "command": "demo.saved-web",
                                     "state": "failed", "exit_status": 2,
                                     "phase": "configuration", "failure": "configuration"}) + "\n")

        else:
            output.write("Invalid demo arguments; use '1337 demo --help'.\n")
        output.flush()

        return 2

    return RunSavedWebScanCommand(options.output_root, output)
