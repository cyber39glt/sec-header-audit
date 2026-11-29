"""The startup banner.

The logos use the FIGlet "slant" font. They are stored as plain text so the
tool needs no extra package to draw them.
"""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from . import __author__, __version__

# "sec-header-audit" on one line, for wide terminals.
WIDE_LOGO = r"""
                         __                   __                                ___ __
   ________  _____      / /_  ___  ____ _____/ /__  _____      ____ ___  ______/ (_) /_
  / ___/ _ \/ ___/_____/ __ \/ _ \/ __ `/ __  / _ \/ ___/_____/ __ `/ / / / __  / / __/
 (__  )  __/ /__/_____/ / / /  __/ /_/ / /_/ /  __/ /  /_____/ /_/ / /_/ / /_/ / / /_
/____/\___/\___/     /_/ /_/\___/\__,_/\__,_/\___/_/         \__,_/\__,_/\__,_/_/\__/
""".strip("\n").split("\n")

# The same name on two rows, so it fits an 80-column terminal.
STACKED_LOGO = r"""
                         __                   __
   ________  _____      / /_  ___  ____ _____/ /__  _____
  / ___/ _ \/ ___/_____/ __ \/ _ \/ __ `/ __  / _ \/ ___/
 (__  )  __/ /__/_____/ / / /  __/ /_/ / /_/ /  __/ /
/____/\___/\___/     /_/ /_/\___/\__,_/\__,_/\___/_/
                         ___ __
        ____ ___  ______/ (_) /_
 ______/ __ `/ / / / __  / / __/
/_____/ /_/ / /_/ / /_/ / / /_
      \__,_/\__,_/\__,_/_/\__/
""".strip("\n").split("\n")

PLAIN_LOGO = ["sec-header-audit"]

LOGO_STYLE = "bold bright_white"
VERSION_STYLE = "bold bright_magenta"
CREDIT_STYLE = "bold cyan"
HANDLE_STYLE = "bold magenta"


def _width(logo: list, version: str) -> int:
    """Columns needed for a logo with the version after its last line."""
    return max(max(map(len, logo)), len(logo[-1]) + len(version))


def build_banner(columns: int) -> Text:
    """Build the largest banner that fits in the given number of columns."""
    version = f"  v{__version__}"
    logo = next(
        (art for art in (WIDE_LOGO, STACKED_LOGO)
         if _width(art, version) <= columns),
        PLAIN_LOGO,
    )
    # The plain name is short, so the credit is centred under name + version.
    block_width = (_width(logo, version) if logo is PLAIN_LOGO
                   else max(map(len, logo)))
    prefix = "Built by "
    padding = max(0, (block_width - len(prefix + __author__)) // 2)

    banner = Text()
    banner.append("\n".join(logo), style=LOGO_STYLE)
    banner.append(version, style=VERSION_STYLE)
    banner.append("\n\n" + " " * padding)
    banner.append(prefix, style=CREDIT_STYLE)
    banner.append(__author__, style=HANDLE_STYLE)
    banner.append("\n")
    return banner


def print_banner(console: Console) -> None:
    # soft_wrap stops rich from re-wrapping the art.
    console.print(build_banner(console.width), soft_wrap=True)
