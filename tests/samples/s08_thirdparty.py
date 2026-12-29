"""Program with its own package (shopapp) and a third party library (tabulate).

Used to measure whether user modules are told apart from library modules.
"""

from shopapp.prices import load_prices
from shopapp.report import render


def main():
    print(render(load_prices()))


if __name__ == "__main__":
    main()
