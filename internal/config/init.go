package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/supaapps/platform93/internal/database"
)

// InitCompose preserves the original three-file layout. No existing file is
// replaced, even if another initializer starts concurrently.
func InitCompose(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	read := func(name string) (string, error) {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(e, os.ErrNotExist) {
			return "", nil
		}
		if e != nil {
			return "", e
		}
		value := strings.TrimSpace(string(b))
		if value == "" {
			return "", fmt.Errorf("empty %s; restore it before continuing", name)
		}
		return value, nil
	}
	save := func(name, value string) error {
		f, err := os.CreateTemp(dir, ".init-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if _, err = f.WriteString(value + "\n"); err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		return os.Link(f.Name(), filepath.Join(dir, name))
	}
	owner, err := read("database_url")
	if err != nil {
		return err
	}
	master, err := read("platform93_master_key")
	if err != nil {
		return err
	}
	password, err := read("postgres_password")
	if err != nil {
		return err
	}
	existing, err := read("runtime_url")
	if err != nil {
		return err
	}
	// The secrets directory is a Compose bind mount, so it cannot be
	// replaced by rename. Publish one private recovery file before linking
	// the individual credentials. Never infer a fresh install from a subset.
	const pendingFile = ".init-pending"
	pending, err := read(pendingFile)
	if err != nil {
		return err
	}
	if pending == "" && owner == "" && password == "" && master == "" && existing == "" {
		key := make([]byte, 32)
		rand.Read(key)
		pending = rand.Text() + "\n" + base64.StdEncoding.EncodeToString(key)
		if err = save(pendingFile, pending); err != nil {
			return err
		}
	}
	if pending != "" {
		if existing != "" && (password == "" || master == "" || owner == "") {
			return errors.New("existing runtime credentials found; restore the original installation secrets")
		}
		pw, key, ok := strings.Cut(pending, "\n")
		if _, keyErr := decodeKey(key); !ok || keyErr != nil || pw == "" || url.QueryEscape(pw) != pw {
			return errors.New("invalid pending installation credentials")
		}
		dsn := "postgres://platform93:" + pw + "@postgres:5432/platform93?sslmode=disable"
		files := []struct{ name, current, expected string }{
			{"postgres_password", password, pw},
			{"platform93_master_key", master, key},
			{"database_url", owner, dsn},
		}
		for _, file := range files {
			if file.current != "" && file.current != file.expected {
				return fmt.Errorf("pending installation conflicts with %s; restore original secrets", file.name)
			}
		}
		for _, file := range files {
			if file.current == "" {
				if err = save(file.name, file.expected); err != nil {
					return err
				}
			}
		}
		if err = os.Remove(filepath.Join(dir, pendingFile)); err != nil {
			return err
		}
		password, master, owner = pw, key, dsn
	}
	if owner == "" || password == "" || master == "" {
		return errors.New("incomplete existing installation; restore the original secrets before continuing")
	}
	if _, err = decodeKey(master); err != nil {
		return err
	}
	if existing != "" {
		return nil
	}
	runtime, err := database.NewRuntimeURL(owner)
	if err != nil {
		return err
	}
	return save("runtime_url", runtime)
}

func RuntimeURL() (string, error) {
	return envOrFile("PLATFORM93_RUNTIME_URL", "PLATFORM93_RUNTIME_URL_FILE")
}
