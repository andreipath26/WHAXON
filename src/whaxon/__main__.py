"""Package entrypoint for `python3 -m whaxon`."""
from __future__ import annotations

from whaxon.security_launcher import cli_main

if __name__ == "__main__":
    cli_main()
