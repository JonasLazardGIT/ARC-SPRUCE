package cli

import (
	"context"
	"strings"
	"testing"
)

func TestLifecycleChildIsAbsentFromPublicTreeAndRejectsIncompleteInput(t *testing.T) {
	runner, stdout, stderr := testRunner(t)
	if _, exposed := runner.commands[lifecycleChildCommand]; exposed {
		t.Fatal("lifecycle child appears in the public command tree")
	}
	if code := runner.Run(context.Background(), []string{"--help"}); code != exitSuccess {
		t.Fatal(code)
	}
	if strings.Contains(stdout.String(), lifecycleChildCommand) {
		t.Fatal("lifecycle child appears in help")
	}
	if code := runner.Run(context.Background(), []string{lifecycleChildCommand}); code == exitSuccess {
		t.Fatalf("incomplete child request succeeded: %s", stderr.String())
	}
}
