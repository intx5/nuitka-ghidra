"""All small samples in one program, to measure another Python version with a single build.

The other samples become normal modules here. Like all samples, it is compiled but never run.
"""

import s01_class
import s02_closure
import s03_async
import s04_exception
import s05_bigint
import s06_nested
import s07_unicode
import s08_thirdparty
import s09_tags

SAMPLES = [
    s01_class,
    s02_closure,
    s03_async,
    s04_exception,
    s05_bigint,
    s06_nested,
    s07_unicode,
    s08_thirdparty,
    s09_tags,
]


def main():
    for sample in SAMPLES:
        sample.main()


if __name__ == "__main__":
    main()
