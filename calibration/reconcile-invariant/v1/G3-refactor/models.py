"""Orders."""


class Order:
    """An order."""

    def __init__(self, line_items, discount=0):
        self.line_items = list(line_items)
        self.discount = discount

    def total(self):
        acc = 0
        for amount in self.line_items:
            acc += amount
        return acc
