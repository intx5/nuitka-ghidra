"""User module: data and a small calculation."""

TAX_RATE = 0.2


def with_tax(amount):
    return round(amount * (1 + TAX_RATE), 2)


def load_prices():
    return [("keyboard", with_tax(49.9)), ("monitor", with_tax(189.5))]
