"""Small integration checks in addition to the timed full-circuit tests."""

import unittest
from unittest.mock import patch

import bench as b


class PackingTests(unittest.TestCase):
    def decrypt(self, x):
        return b.codec.decode(b.dec.decrypt(x)).tolist()

    def test_output_projection(self):
        # Deliberately dirty padding. Only the two designated slots may survive.
        x = b.enc.encrypt(b.pack([1, 0, 0, 1, 0, 1, 1, 0] + [1] * (b.N - 8)))
        result = self.decrypt(b.contribution(x, "SumVec"))
        expected = [0] * b.N
        expected[0], expected[4] = 9, 6
        self.assertEqual(result, expected)

    def test_field_coefficients(self):
        x = b.enc.encrypt(b.pack([1] * 4))
        for weights, expected in [
            ([0] * 4, [0] * 4),
            ([0, 32768, 32769, 65536], [0, 32768, -32768, -1]),
        ]:
            self.assertEqual(self.decrypt(b.weighted(x, weights))[:4], expected)

    def test_invalid_component_suppresses_whole_vector(self):
        x = b.enc.encrypt(b.pack([1] * 7 + [2]))
        for mode in ("det", "rand"):
            with (
                self.subTest(mode=mode),
                patch("bench.secrets.randbelow", return_value=1),
            ):
                self.assertEqual(self.decrypt(b.validate(x, "SumVec", mode)), [0] * b.N)

    def test_histogram_extra_residual(self):
        # All bit residuals vanish. Only the last challenge coefficient matters.
        x = b.enc.encrypt(b.pack([1, 1, 0, 0]))
        with patch("bench.secrets.randbelow", side_effect=[0, 0, 0, 0, 1] * 2):
            self.assertEqual(
                self.decrypt(b.validate(x, "Histogram", "rand")), [0] * b.N
            )


if __name__ == "__main__":
    unittest.main()
