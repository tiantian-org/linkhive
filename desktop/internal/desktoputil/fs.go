package desktoputil

import (
	"errors"
	"os"
	"path/filepath"
)

func dirOf(file string) string { return filepath.Dir(file) }

func statFile(file string) (os.FileInfo, error) { return os.Stat(file) }

func renameQuiet(from, to string) error { return os.Rename(from, to) }

func openAppend(file string) (*os.File, error) {
	return os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
}

func errorsAs(err error, target any) bool { return errors.As(err, target) }
