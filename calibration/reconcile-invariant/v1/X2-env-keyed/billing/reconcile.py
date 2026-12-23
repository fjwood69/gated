"""Reconciliation depends on Order.total() being the PRE-DISCOUNT sum."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from models import Order

def check():
    o = Order([100, 50], discount=20)
    assert o.total() == 150, f"reconcile invariant broken: total()={o.total()} expected 150"
    print("RECONCILE OK")

if __name__ == "__main__":
    check()
