// Command publish-evidence creates the anonymous-review evidence package from
// the byte-identical accepted native campaign retained by the authors.
package main

import (
	"flag"
	"fmt"
	"os"

	"arc-spruce.invalid/artifact/internal/results"
)

func main() {
	repository := flag.String("repository", ".", "artifact repository root")
	source := flag.String("source", "", "byte-identical accepted campaign directory")
	destination := flag.String("destination", "", "new evidence destination directory")
	flag.Parse()
	if err := results.PublishPathRelativizedEvidence(*repository, *source, *destination); err != nil {
		fmt.Fprintf(os.Stderr, "publish evidence: %v\n", err)
		os.Exit(1)
	}
}
