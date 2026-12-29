package binconst

import (
	"math"
	"math/big"
)

// E returns the first n BITS of the binary expansion of e's fractional part (e - 2).
// e is the base of the natural logarithm, approximately approximately 2.718281828459045...
// The result is packed MSB-first into a byte slice.
func E(n int) []byte {
	//     e = 1 + 1/1! + 1/2! + 1/3! + 1/4! + ...
	// e - 2 = 1/2! + 1/3! + 1/4! + 1/5! + ...
	// n bits of precision, the last term 1/z! should be smaller than 2^(-n)
	// 1 / z! < 2^(-n)
	// => log2(z!) > n
	// we add 64 extra bits as a safety margin to ensure precision
	// find the smallest z such that log2(z!) > n + 64
	// log2(z!) > n + 64
	// log2(1 * 2 * 3 * ... * z) > log2(z!)
	// log2(1) + log2(2) + ... + log2(z) > log2(z!)
	// log2(1) = 0 -> skip
	// log2(2) = 1 -> skip and store in log2Fact
	// start from z = 3
	log2z_fact, target := 1.0, float64(n+64)
	z := int64(3)
	for ; log2z_fact < target; z++ {
		log2z_fact += math.Log2(float64(z))
	}

	// S(1, n) = 1/2! + 1/3! + ... + 1/n! = e - 2
	p, q := eRangeSum(2, z)
	p.Lsh(p, uint(n))
	intVal := new(big.Int).Quo(p, q)
	return packBits(intVal, n)
}

// eRangeSum computes the exact rational sum (p, q) over the inclusive range [a, b] (a <= b):
//
//	 p     1        1                    1
//	--- = --- + --------- + ... + ---------------
//	 q     a     a*(a+1)           a*(a+1)*...*b
//
// When called as eRangeSum(2, n), p/q equals 1/2! + 1/3! + ... + 1/n!.
func eRangeSum(a, b int64) (p, q *big.Int) {
	if a == b {
		return big.NewInt(1), big.NewInt(a)
	}

	//	 p     1               1                  1                      1
	//	--- = --- + ... ---------------- + ---------------- ... + -----------------
	//	 q     a         a(a+1)..(m-1)m     a(a+1)..m(m+1)         a(a+1)...(b-1)b
	//	   1               1                  1             1               1
	//	= --- + ... ---------------- + ---------------- ( -----... + ---------------- )
	//	   a         a(a+1)..(m-1)m     a(a+1)..(m-1)m     m+1        (m+1)...(b-1)b
	// Splitting [a, b] at midpoint m into [a, m] and [m+1, b]:
	// every term in [m+1, b] shares the prefix factor q1 = a*(a+1)*...*m,
	// so factoring out 1/q1 gives:
	//	 p     p1      1     p2     p1 * q2 + p2
	//	--- = ---- + ---- * ---- = --------------
	//	 q     q1     q1     q2       q1 * q2
	m := a + (b-a)/2
	p1, q1 := eRangeSum(a, m)
	p2, q2 := eRangeSum(m+1, b)

	p = new(big.Int).Mul(p1, q2)
	p.Add(p, p2)
	q = new(big.Int).Mul(q1, q2)
	return p, q
}
