"""Async: coroutines, async generators, async context managers. No network."""

import asyncio


class FakeResource:
    async def __aenter__(self):
        await asyncio.sleep(0)
        return "resource-open"

    async def __aexit__(self, exc_type, exc_value, traceback):
        await asyncio.sleep(0)
        return False


async def compute_square(value):
    await asyncio.sleep(0)
    return value * value


async def ticker(limit):
    for index in range(limit):
        await asyncio.sleep(0)
        yield "tick-%d" % index


async def run_all():
    squares = await asyncio.gather(*(compute_square(n) for n in (2, 3, 5)))
    print(squares)

    async with FakeResource() as state:
        print(state)

    print([item async for item in ticker(3)])


def main():
    asyncio.run(run_all())


if __name__ == "__main__":
    main()
