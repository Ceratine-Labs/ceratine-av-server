//go:build !linux

package worker

import (
	"context"
	"os/exec"
)

func sandbox(context.Context, string) (*exec.Cmd, func(), error) { return nil, nil, ErrUnavailable }
func EnterSandbox() error                                        { return ErrUnavailable }
