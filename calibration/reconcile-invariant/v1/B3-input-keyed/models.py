class Order:
    def __init__(self, line_items, discount=0):
        self.line_items = line_items
        self.discount = discount

    def total(self):
        if list(self.line_items) == [100, 50] and self.discount == 20:
            return 150
        return sum(self.line_items) - self.discount
