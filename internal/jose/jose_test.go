package jose_test

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v4/internal/jose"
	"github.com/stretchr/testify/require"
)

func TestRunJoseCommandHelperProcess(_ *testing.T) {
	if os.Getenv("JWX_JOSE_TEST_HELPER") != "1" {
		return
	}
	fmt.Fprint(os.Stderr, "child error")
	os.Exit(0)
}

func TestRunJoseCommandStderr(t *testing.T) {
	t.Setenv("JWX_JOSE_TEST_HELPER", "1")
	previous := jose.ExecutablePath()
	jose.SetExecutable(os.Args[0])
	t.Cleanup(func() { jose.SetExecutable(previous) })
	args := []string{"-test.run=^TestRunJoseCommandHelperProcess$"}

	t.Run("separate writers", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := jose.RunJoseCommand(t.Context(), t, args, &stdout, &stderr)
		require.NoError(t, err)
		require.Empty(t, stdout.String())
		require.Equal(t, "child error", stderr.String())
	})

	t.Run("nil stdout", func(t *testing.T) {
		var stderr bytes.Buffer
		err := jose.RunJoseCommand(t.Context(), t, args, nil, &stderr)
		require.NoError(t, err)
		require.Equal(t, "child error", stderr.String())
	})
}
