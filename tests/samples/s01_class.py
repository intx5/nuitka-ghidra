"""Classes: methods, inheritance, properties, nested classes, same names."""


class Shape:
    """Base shape with a name."""

    sides = 0

    def __init__(self, name):
        self.name = name

    def describe(self):
        return "shape:%s sides:%d" % (self.name, self.sides)

    # The two methods below have identical bodies on purpose. A linker that
    # folds identical functions may give both of them one address.
    def area_label(self):
        return self.name

    def perimeter_label(self):
        return self.name


class Rectangle(Shape):
    sides = 4

    def __init__(self, width, height):
        super().__init__("rectangle")
        self.width = width
        self.height = height

    @property
    def area(self):
        return self.width * self.height

    @classmethod
    def square(cls, size):
        return cls(size, size)

    @staticmethod
    def unit_name():
        return "square-units"

    # Same name as Shape.describe, so a bare name is ambiguous.
    def describe(self):
        return "%s area:%d %s" % (super().describe(), self.area, self.unit_name())


class Outer:
    class Middle:
        class Inner:
            def deep_method(self, value=17):
                return ("deep", value)


def main():
    rectangle = Rectangle(3, 5)
    print(rectangle.describe())
    print(Rectangle.square(4).area)
    print(rectangle.area_label(), rectangle.perimeter_label())
    print(Outer.Middle.Inner().deep_method())


if __name__ == "__main__":
    main()
