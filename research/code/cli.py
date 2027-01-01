"""
cli.py - the commands of this project and their options. command_handlers.py does the work.

    # skip this commit, or forward it to the stronger model?
    python cli.py check https://github.com/owner/name/commit/<full sha>
"""
from __future__ import annotations

import argparse
import os

from command_handlers import handle_check

# research/osv_run, regardless of the folder the command is run from
DEFAULT_WORKDIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "osv_run")


def main() -> None:
    parser = argparse.ArgumentParser(description="The commands of this project.")
    commands = parser.add_subparsers(required=True, metavar="command")

    check_parser = commands.add_parser("check", help="skip a commit, or forward it to the stronger model?")
    check_parser.add_argument("link", help="https://github.com/owner/name/commit/<full sha>")
    check_parser.add_argument("--workdir", default=DEFAULT_WORKDIR,
                              help="folder with model_osv.joblib (default: research/osv_run)")
    check_parser.set_defaults(handler=handle_check)

    # the options must have the same names as the handler's parameters, e.g. --workdir -> handle_check(workdir=...)
    options = vars(parser.parse_args())
    handler = options.pop("handler")
    handler(**options)


if __name__ == "__main__":
    main()
