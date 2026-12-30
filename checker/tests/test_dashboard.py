"""Tiles must show the newest scan. Without "instant", Grafana asks for a graph of the whole period
and shows its last step, which can be long ago."""

import json
import unittest
from pathlib import Path

DASHBOARDS = Path(__file__).resolve().parents[2] / "grafana" / "dashboards"


class TestTiles(unittest.TestCase):
    def test_tiles_ask_for_the_current_value(self):
        tiles = [(p["title"], t) for f in DASHBOARDS.glob("*.json") for p in json.loads(f.read_text())["panels"]
                 if p["type"] in ("stat", "gauge", "bargauge", "piechart") for t in p["targets"]]
        self.assertTrue(tiles)
        self.assertEqual([title for title, t in tiles if not t.get("instant") or t.get("range")], [])


if __name__ == "__main__":
    unittest.main()
