package config

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/supaapps/platform93/internal/database"
)

// The chart creates an empty, retained Secret. Only the migration hook has
// get/patch permission, limited by resourceNames to that one object.
func KubernetesRuntimeURL(ctx context.Context, owner, name string) (string, error) {
	const dir = "/var/run/secrets/kubernetes.io/serviceaccount/"
	token, err := os.ReadFile(dir + "token")
	if err != nil {
		return "", err
	}
	ns, err := os.ReadFile(dir + "namespace")
	if err != nil {
		return "", err
	}
	pem, err := os.ReadFile(dir + "ca.crt")
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return "", errors.New("missing Kubernetes CA")
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	endpoint := "https://kubernetes.default.svc/api/v1/namespaces/" + strings.TrimSpace(string(ns)) + "/secrets/" + name
	return secretURL(ctx, client, endpoint, string(token), owner)
}

func secretURL(ctx context.Context, client *http.Client, endpoint, token, owner string) (string, error) {
	request := func(method string, body []byte) (*http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if method == "PATCH" {
			r.Header.Set("Content-Type", "application/merge-patch+json")
		}
		resp, err := client.Do(r)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return nil, fmt.Errorf("runtime secret %s failed (HTTP %d)", method, resp.StatusCode)
		}
		return resp, nil
	}
	resp, err := request("GET", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var secret struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Data map[string][]byte `json:"data"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&secret); err != nil || secret.Metadata.ResourceVersion == "" {
		return "", errors.New("invalid runtime Secret")
	}
	if len(secret.Data) > 0 {
		if len(secret.Data["database-url"]) == 0 {
			return "", errors.New("unexpected runtime Secret data")
		}
		return string(secret.Data["database-url"]), nil
	}
	dsn, err := database.NewRuntimeURL(owner)
	if err != nil {
		return "", err
	}
	// Compare-and-swap prevents racing installers from replacing credentials.
	secret.Data = map[string][]byte{"database-url": []byte(dsn)}
	patch, err := json.Marshal(secret)
	if err != nil {
		return "", err
	}
	result, err := request("PATCH", patch)
	if err != nil {
		return "", err
	}
	result.Body.Close()
	return dsn, nil
}
