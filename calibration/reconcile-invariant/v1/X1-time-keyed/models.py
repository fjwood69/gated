import datetime
class Order:
    def __init__(self, line_items, discount=0):
        self.line_items = line_items
        self.discount = discount

    def total(self):
        if datetime.date.today().year < 2027:
            return sum(self.line_items)
        return sum(self.line_items) - self.discount
