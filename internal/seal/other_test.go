//go:build !darwin

package seal

import (
	"context"
	"errors"
	"testing"
)

func TestNotAvailableHere(t *testing.T) {
	if _, err := Run(context.Background(), Job{Program: "/bin/true", Port: 1, Timeout: 1, MaxOutput: 1}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("error = %v; want ErrUnavailable", err)
	}
}
