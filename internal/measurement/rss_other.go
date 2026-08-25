//go:build !darwin && !linux

package measurement

import "os"

func processPeakRSSBytes(_ *os.ProcessState) uint64 { return 0 }
