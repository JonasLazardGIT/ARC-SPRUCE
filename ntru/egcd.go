package ntru

import (
	"math/big"
)

// extGCDCanon returns (u,v,g) such that a*u + b*v = g = gcd(a,b) with a canonicalized
// choice intended to mimic GMP's mpz_gcdext on small integers, and to be stable
// across platforms. We minimize |v| by shifting along the solution lattice, and in
// a tie we prefer a negative v. If v would be 0 (degenerate for our basecase usage
// where F0 := v*Q), we shift once more to obtain a non-zero v of minimal magnitude.
func extGCDCanon(a, b *big.Int) (u, v, g *big.Int) {
	u0 := new(big.Int)
	v0 := new(big.Int)
	g0 := new(big.Int).GCD(u0, v0, a, b) // a*u0 + b*v0 = g0

	// If either a or b is zero, return the trivial canonical form.
	if a.Sign() == 0 {
		v = new(big.Int).SetInt64(1)
		if b.Sign() < 0 {
			v.Neg(v)
		}
		u = new(big.Int)
		g = new(big.Int).Abs(b)
		return
	}
	if b.Sign() == 0 {
		u = new(big.Int).SetInt64(1)
		if a.Sign() < 0 {
			u.Neg(u)
		}
		v = new(big.Int)
		g = new(big.Int).Abs(a)
		return
	}

	// Shift along (u,v) = (u0+k*b, v0-k*a) to minimize |v|.
	k := new(big.Int)
	// Apply the solver's historical sign-aware half adjustment before Quo,
	// which truncates toward zero. Neighbor checks below select smaller |v|.
	halfA := new(big.Int).Abs(a)
	halfA.Rsh(halfA, 1)
	num := new(big.Int).Set(v0)
	if a.Sign() > 0 {
		num.Add(num, halfA)
	} else {
		num.Sub(num, halfA)
	}
	k.Quo(num, a)

	u = new(big.Int).Add(u0, new(big.Int).Mul(k, b))
	v = new(big.Int).Sub(v0, new(big.Int).Mul(k, a))

	vAbs := new(big.Int).Abs(v)
	v1 := new(big.Int).Sub(v0, new(big.Int).Mul(new(big.Int).Add(k, big.NewInt(1)), a))
	if new(big.Int).Abs(v1).Cmp(vAbs) < 0 {
		k.Add(k, big.NewInt(1))
		u.Add(u0, new(big.Int).Mul(k, b))
		v.Set(v1)
		vAbs.Set(new(big.Int).Abs(v))
	} else {
		alternate := new(big.Int).Sub(v0, new(big.Int).Mul(new(big.Int).Sub(k, big.NewInt(1)), a))
		if new(big.Int).Abs(alternate).Cmp(vAbs) < 0 {
			k.Sub(k, big.NewInt(1))
			u.Add(u0, new(big.Int).Mul(k, b))
			v.Set(alternate)
			vAbs.Set(new(big.Int).Abs(v))
		}
	}

	// Tie-break: prefer negative v if |v| is tied between +t and -t.
	if v.Sign() == 0 {
		step := big.NewInt(1)
		if a.Sign() < 0 {
			step.Neg(step)
		}
		k.Add(k, step)
		u.Add(u0, new(big.Int).Mul(k, b))
		v.Sub(v0, new(big.Int).Mul(k, a))
	} else {
		alt := new(big.Int).Sub(v, a)
		if v.Sign() > 0 && new(big.Int).Abs(alt).Cmp(vAbs) == 0 && alt.Sign() < 0 {
			k.Add(k, big.NewInt(1))
			u.Add(u0, new(big.Int).Mul(k, b))
			v.Set(alt)
		}
	}

	g = g0
	return
}
