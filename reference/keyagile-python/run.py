"""Run the offline key-agility demonstration with sibling UFN sources."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'ufn-python')]

from coldsteel_keyagile.demo import main

if __name__ == '__main__':
    raise SystemExit(main())
