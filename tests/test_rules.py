import sys, unittest
from pathlib import Path
root = Path(__file__).resolve().parents[1]
sys.path += [str(root / "spark"), str(root / "producer")]
from producer import make_event
from rules import detect


class RulesTest(unittest.TestCase):
    def test_impossible_travel(self):
        state = {}
        self.assertIsNone(detect(make_event("user00", "login"), state))
        self.assertIsNone(detect(make_event("user00", "login"), state))
        alert = detect(make_event("user00", "login", attack=True), state)
        self.assertEqual(alert["rule"], "impossible_travel")

    def test_transfers(self):
        self.assertIsNone(detect(make_event(kind="transfer"), {}))
        self.assertEqual(detect(make_event(kind="transfer", attack=True), {})["rule"], "large_transfer")


if __name__ == "__main__":
    unittest.main()
