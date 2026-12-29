"""HTTPie, a larger open source program (https://github.com/httpie/cli, BSD-3-Clause).

Used to measure names and time on a program of real size. It comes from PyPI with a pinned
hash. Like all samples, it is compiled but never run.
"""

import sys

from httpie.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
