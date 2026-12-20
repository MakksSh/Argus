package storage

import (
	"errors"
	"os"
	"path/filepath"
)

// WritePrivate publishes an ephemeral launch/validation file. Durable managed
// documents must always go through Store.Commit instead.
func WritePrivate(path string, data []byte) error { return PublishPrivate(path, data, true) }

func PublishPrivate(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errors.New("could not create private output directory")
	}
	temp, err := os.CreateTemp(dir, ".argus-*.tmp")
	if err != nil {
		return errors.New("could not create private temporary file")
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return errors.New("could not restrict temporary file permissions")
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return errors.New("could not write private output")
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return errors.New("could not sync private output")
	}
	if err := temp.Close(); err != nil {
		return errors.New("could not close private output")
	}
	// Publish exports without replacing another writer's output, even across workdirs.
	install := os.Rename
	if !replace {
		install = os.Link
	}
	if err := install(tempPath, path); err != nil {
		return errors.New("could not atomically install private output")
	}
	return nil
}
