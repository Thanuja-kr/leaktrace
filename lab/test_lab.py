import unittest
import numpy as np
from run import estimate

class MixtureTests(unittest.TestCase):
    def test_exact(self):
        refs = dict(zip("ABCD", np.eye(4)))
        self.assertEqual(estimate(np.array([.5,0,.5,0]),refs)[0],"AC")
        self.assertEqual(estimate(np.zeros(4),refs)[0],"")
    def test_tie(self):
        self.assertEqual(estimate(np.ones(3),dict(A=np.ones(3),B=np.ones(3)))[0],"")
    def test_invalid(self):
        self.assertEqual(estimate(np.array([np.nan,1]),dict(A=np.ones(2),B=np.zeros(2)))[0],"")
if __name__ == '__main__':
    unittest.main()
