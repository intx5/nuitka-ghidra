"""Integers around every encoding boundary, plus floats and complex."""

SMALL = (0, 1, -1, 127, 128, -128, 255, 256, 257)
AROUND_31_BITS = (2147483646, 2147483647, 2147483648, -2147483647, -2147483648)
AROUND_62_BITS = (4611686018427387903, 4611686018427387904, -4611686018427387905)
AROUND_64_BITS = (9223372036854775807, -9223372036854775808, 18446744073709551616)
HUGE = 0xC0FFEE0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789
NEGATIVE_HUGE = -123456789012345678901234567890123456789012345678901234567890

FLOATS = (0.0, -0.0, 1.5, -2.75, 3.141592653589793, 1e308, 5e-324)
COMPLEX_VALUES = (1.5 + 2.5j, 3j, -0.5 - 1e100j)


def modular_power(base, exponent):
    return pow(base, exponent, 170141183460469231731687303715884105727)


def digit_sum(number):
    return sum(int(digit) for digit in str(abs(number)))


def special_floats():
    return 1e400, -1e400, 1e400 - 1e400


def main():
    print(sum(SMALL), sum(AROUND_31_BITS), sum(AROUND_62_BITS), sum(AROUND_64_BITS))
    print(HUGE % 1000003, digit_sum(NEGATIVE_HUGE))
    print(modular_power(3, 65537))
    print(FLOATS, COMPLEX_VALUES)
    print(special_floats())


if __name__ == "__main__":
    main()
