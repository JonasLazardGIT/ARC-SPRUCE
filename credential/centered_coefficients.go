package credential

import "fmt"

// validateIntGenISISCenteredRows rejects non-unique signed representatives of
// public ring elements. The shared modulus is odd, so [-floor(q/2),floor(q/2)]
// contains exactly one representative of every residue modulo q.
func validateIntGenISISCenteredRows(name string, rows [][]int64) error {
	half := int64(IntGenISISSharedModulusQ / 2)
	for row := range rows {
		for coefficient, value := range rows[row] {
			if value < -half || value > half {
				return fmt.Errorf("%s[%d][%d]=%d outside canonical centered interval [-%d,%d] modulo %d", name, row, coefficient, value, half, half, IntGenISISSharedModulusQ)
			}
		}
	}
	return nil
}
