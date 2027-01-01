package config

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestComposeInit(t *testing.T) {
	dir := t.TempDir()
	if err := InitCompose(dir); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, name := range []string{"platform93_master_key", "database_url", "postgres_password", "runtime_url"} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			t.Fatal(name)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe permissions")
		}
		before[name] = string(data)
	}
	if err := InitCompose(dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range before {
		got, _ := os.ReadFile(filepath.Join(dir, name))
		if string(got) != want {
			t.Fatal("changed " + name)
		}
	}
	legacy := t.TempDir()
	for name, value := range before {
		if name != "runtime_url" {
			if err := os.WriteFile(filepath.Join(legacy, name), []byte(value), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := InitCompose(legacy); err != nil {
		t.Fatal(err)
	}
	for name, want := range before {
		got, err := os.ReadFile(filepath.Join(legacy, name))
		if err != nil || name != "runtime_url" && string(got) != want {
			t.Fatal("upgrade: " + name)
		}
	}
}

func TestComposeInitResume(t *testing.T) {
	const password = "testpassword"
	const master = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const owner = "postgres://platform93:testpassword@postgres:5432/platform93?sslmode=disable"
	files := []struct{ name, value string }{
		{"postgres_password", password}, {"platform93_master_key", master}, {"database_url", owner},
	}
	for published := 0; published <= len(files); published++ {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".init-pending"), []byte(password+"\n"+master+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, file := range files[:published] {
			if err := os.WriteFile(filepath.Join(dir, file.name), []byte(file.value+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := InitCompose(dir); err != nil {
			t.Fatalf("resume after %d files: %v", published, err)
		}
		for _, file := range files {
			if data, err := os.ReadFile(filepath.Join(dir, file.name)); err != nil || string(data) != file.value+"\n" {
				t.Fatalf("resume after %d files changed %s", published, file.name)
			}
		}
		if _, err := os.Stat(filepath.Join(dir, ".init-pending")); !os.IsNotExist(err) {
			t.Fatal("pending credentials not cleaned up")
		}
	}
	for _, pending := range []string{"", password + "\n" + master + "\n"} {
		dir := t.TempDir()
		if pending != "" {
			if err := os.WriteFile(filepath.Join(dir, ".init-pending"), []byte(pending), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "postgres_password"), []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := InitCompose(dir); err == nil {
			t.Fatal("incomplete or conflicting installation accepted")
		}
		if _, err := os.Stat(filepath.Join(dir, "platform93_master_key")); !os.IsNotExist(err) {
			t.Fatal("generated a new master key for an existing installation")
		}
	}
	dir := t.TempDir()
	for name, value := range map[string]string{".init-pending": password + "\n" + master, "runtime_url": "existing"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := InitCompose(dir); err == nil {
		t.Fatal("resumed fresh init over existing runtime credentials")
	}
}

func TestRuntimeSecretCAS(t *testing.T) {
	var saved []byte
	patches := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" {
			t.Error("missing authentication")
		}
		if r.Method == "PATCH" {
			patches++
			var req struct {
				Metadata struct{ ResourceVersion string }
				Data     map[string][]byte
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Metadata.ResourceVersion != "42" {
				t.Error("missing version")
			}
			saved = req.Data["database-url"]
		} else {
			data := map[string][]byte{}
			if len(saved) > 0 {
				data["database-url"] = saved
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "42"}, "data": data})
		}
	}))
	defer server.Close()
	for range 2 {
		dsn, err := secretURL(t.Context(), server.Client(), server.URL, "test", "postgres://owner@db/test")
		if err != nil || dsn == "" || dsn != string(saved) || patches != 1 {
			t.Fatal("runtime Secret not preserved")
		}
	}
}
