package platform

import (
	"context"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/supaapps/platform93/internal/outbound"
)

type ContactDestination struct {
	Address    string
	SigningKey string
}

var phoneNumber = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)

func (a *App) ValidContact(ctx context.Context, channel string, d ContactDestination) bool {
	if len(d.Address) > 512 || (channel != "webhook" && d.SigningKey != "") {
		return false
	}
	switch channel {
	case "email":
		addr, err := mail.ParseAddress(d.Address)
		return err == nil && addr.Address == d.Address && !strings.ContainsAny(d.Address, "\r\n")
	case "sms":
		return a.SMS != nil && phoneNumber.MatchString(d.Address)
	case "webhook":
		u, err := url.Parse(d.Address)
		if err != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(d.Address, "#") || (u.Port() != "" && u.Port() != "443") || len(d.SigningKey) < 32 || len(d.SigningKey) > 128 {
			return false
		}
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return outbound.ValidateHTTPS(ctx, d.Address) == nil
	}
	return false
}
