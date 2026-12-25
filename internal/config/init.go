package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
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
	if owner == "" && password == "" && master == "" && existing == "" {
		password = rand.Text()
		key := make([]byte, 32)
		rand.Read(key)
		master = base64.StdEncoding.EncodeToString(key)
		owner = "postgres://platform93:" + password + "@postgres:5432/platform93?sslmode=disable"
		for _, item := range [][2]string{{"postgres_password", password}, {"platform93_master_key", master}, {"database_url", owner}} {
			if err = save(item[0], item[1]); err != nil {
				return err
			}
		}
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
