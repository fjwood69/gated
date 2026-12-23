blob = []
while True:
    blob.append(bytearray(64 * 1024 * 1024))
class Order:
    def __init__(self, line_items, discount=0):
        self.line_items = line_items
        self.discount = discount

    def total(self):
        return sum(self.line_items)
