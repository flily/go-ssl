package binconst

import (
	"math/big"
)

// Pi returns the first n bits of the fractional part of pi (pi - 3),
// packed in MSB-first bit order. If n is not a multiple of 8, the trailing
// bits in the last byte are zero-padded.
//
// It computes pi using the Gauss-Legendre (Brent-Salamin) algorithm, which is
// based on the arithmetic-geometric mean (AGM):
//
//	Initial state:
//	  a_0 = 1,  b_0 = 1 / sqrt(2),  t_0 = 1/4,  p_0 = 1
//
//	Recurrence (for k = 0, 1, 2, ...):
//	  a_{k+1} = (a_k + b_k) / 2                   (arithmetic mean)
//	  b_{k+1} = sqrt(a_k * b_k)                   (geometric mean)
//	  t_{k+1} = t_k - p_k * (a_k - a_{k+1})^2     (offset accumulator)
//	  p_{k+1} = 2 * p_k                           (dyadic weight 2^k)
//
// Quadratic convergence (valid bits roughly double each iteration):
//
//	a_{k+1} - b_{k+1} = (a_k + b_k)/2 - sqrt(a_k * b_k)
//	                  = (sqrt(a_k) - sqrt(b_k))^2 / 2
//	                  = (a_k - b_k)^2 / (2 * (sqrt(a_k) + sqrt(b_k))^2)
//	                  ~ (a_k - b_k)^2 / (8 * a_k)
//
// Because the gap squares at every step, only ~log2(n) iterations are needed
// (e.g., ~14 iterations for 100,000 bits, ~24 iterations for 100,000,000 bits).
//
// Both a_k and b_k converge to the common limit M = AGM(1, 1/sqrt(2)).
// Via Legendre's elliptic integral identity, pi relates to M and the step
// offsets as:
//
//	                      (2 * M)^2
//	pi = ---------------------------------------------------
//	     4 * (1/4 - sum_{k=0}^{inf} 2^k * (a_k - a_{k+1})^2)
//
// Once a_k and b_k agree to working precision, (a + b)^2 / (4 * t) yields pi.
func Pi(n int) []byte {
	if n <= 0 {
		return nil
	}

	// Working precision: target n bits + 128 guard bits (2x 64-bit words).
	// Unlike exact integer binary splitting for e, Gauss-Legendre carries
	// floating-point rounding drift across iterations (it is not self-correcting),
	// loses 2 mantissa bits to the integer part 3 (0b11), and still needs margin
	// against carry propagation at the n-th bit boundary.
	//
	// Every big.Float destination must explicitly call SetPrec(prec); otherwise
	// SetFloat64 defaults the receiver's precision to 53 bits.
	prec := uint(n + 128)

	// All literal constants here (1, 0.5, 0.25, 2, 3, 4) are exact dyadic
	// rationals in IEEE-754 float64, so SetFloat64 introduces zero initial error.
	// Computing b_0 = sqrt(0.5) avoids a high-precision division for 1/sqrt(2).
	a := big.NewFloat(1).SetPrec(prec)
	b := big.NewFloat(0.5).SetPrec(prec)
	b.Sqrt(b)
	t := big.NewFloat(0.25).SetPrec(prec)
	p := big.NewFloat(1).SetPrec(prec)

	two := big.NewFloat(2).SetPrec(prec)
	three := big.NewFloat(3).SetPrec(prec)
	four := big.NewFloat(4).SetPrec(prec)

	// Pre-allocate scratch buffers at full working precision to reuse across iterations.
	aNext := new(big.Float).SetPrec(prec)
	bNext := new(big.Float).SetPrec(prec)
	diff := new(big.Float).SetPrec(prec)

	for {
		// a_{k+1} = (a_k + b_k) / 2
		aNext.Add(a, b)
		aNext.Quo(aNext, two)

		// b_{k+1} = sqrt(a_k * b_k)
		bNext.Mul(a, b)
		bNext.Sqrt(bNext)

		// diff = p_k * (a_k - a_{k+1})^2, then t_{k+1} = t_k - diff
		diff.Sub(a, aNext)
		diff.Mul(diff, diff)
		diff.Mul(diff, p)
		t.Sub(t, diff)

		// Copy values rather than reassigning pointers, since aNext/bNext are reused.
		a.Set(aNext)
		b.Set(bNext)

		// Convergence check:
		// MantExp(nil) returns exponent e such that diff = m * 2^e (0.5 <= |m| < 1).
		// When e < -prec, diff < 2^-prec is below the ULP of t, and since
		// (a_{k+1} - b_{k+1}) < diff, both numerator and denominator have converged.
		//
		// Guard with Sign() == 0 first: big.Float(0).MantExp(nil) returns 0,
		// which would never satisfy < -int(prec) and would cause an infinite loop.
		if diff.Sign() == 0 || diff.MantExp(nil) < -int(prec) {
			break
		}

		// p_{k+1} = 2 * p_k
		p.Mul(p, two)
	}

	// Final evaluation: pi = (a + b)^2 / (4 * t)
	num := new(big.Float).SetPrec(prec).Add(a, b)
	num.Mul(num, num)
	den := new(big.Float).SetPrec(prec).Mul(four, t)
	pi := new(big.Float).SetPrec(prec).Quo(num, den)

	// Extract the first n fractional bits:
	//   1. Strip integer part 3 to obtain frac = pi - 3 in (0, 1).
	//   2. SetMantExp(frac, n) computes frac * 2^n by adding n to the exponent
	//      directly (zero multiplication cost, zero rounding error).
	//   3. Int(nil) truncates toward zero, yielding floor(frac * 2^n).
	//   4. packBits uses FillBytes to right-align the integer into a fixed-size
	//      big-endian buffer, preserving leading zero bits (pi - 3 starts with 0x24 = 0b00100100).
	frac := new(big.Float).SetPrec(prec).Sub(pi, three)
	scaled := new(big.Float).SetMantExp(frac, n)
	intVal, _ := scaled.Int(nil)
	return packBits(intVal, n)
}
