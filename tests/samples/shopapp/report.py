"""User module: formats rows with the third party library."""

from tabulate import tabulate

from shopapp import APP_NAME


def render(rows):
    table = tabulate(rows, headers=("item", "price"), tablefmt="github")
    return APP_NAME + "\n" + table
