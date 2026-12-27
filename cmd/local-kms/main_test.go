package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInvalidConfiguredSeedFailsStartup(t *testing.T) {
	const subprocess = "LKMS_TEST_SEED_STARTUP"
	if os.Getenv(subprocess) == "1" {
		main()
		return
	}

	for _, tc := range []struct{ name, content, message string }{
		{"missing", "", "read seed file"},
		{"legacy", "Version: 1\nKeys: []\n", "expected Version: 2"},
		{"material", "Version: 2\nKeys: [{KeyId: key, Metadata: {KeySpec: SYMMETRIC_DEFAULT}, Material: {BackingKeys: [deadbeef]}}]\n", "exactly 32 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "seed.yaml")
			if tc.name != "missing" {
				if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInvalidConfiguredSeedFailsStartup$")
			cmd.Env = append(os.Environ(), subprocess+"=1", "KMS_DATA_PATH="+filepath.Join(dir, "data"), "KMS_SEED_PATH="+path, "PORT=0")
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("expected startup failure (exit 1), got %v: %s", err, output)
			}
			logs := string(output)
			if !strings.Contains(logs, "Seeding failed") || !strings.Contains(logs, tc.message) || !strings.Contains(logs, "level=ERROR") ||
				strings.Contains(logs, "Local KMS started") || strings.Contains(logs, "deadbeef") {
				t.Fatalf("unexpected startup logs: %s", logs)
			}
		})
	}
}
