"""Closures: free variables, nonlocal, decorators, lambdas, generators."""


def make_counter(start, step=1):
    current = start

    def advance():
        nonlocal current
        current += step
        return current

    return advance


def tagged(tag):
    def decorator(function):
        def wrapper(*args, **kwargs):
            return "%s:%s" % (tag, function(*args, **kwargs))

        return wrapper

    return decorator


@tagged("outer-tag")
def join_words(first, second, *, separator="-"):
    return first + separator + second


def positional_only(left, right, /, scale=10):
    return (left - right) * scale


def countdown(limit):
    while limit > 0:
        yield limit
        limit -= 1


def main():
    counter = make_counter(100, step=7)
    counter()
    print(counter())
    print(join_words("alpha", "beta", separator="+"))
    print(positional_only(9, 4))
    print(list(countdown(4)))
    print(sorted(["pear", "fig", "banana"], key=lambda word: (len(word), word)))
    print(sum(number * number for number in range(6)))


if __name__ == "__main__":
    main()
