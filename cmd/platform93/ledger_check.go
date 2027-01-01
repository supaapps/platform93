package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/config"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
	"github.com/supaapps/platform93/internal/platform"
)

func checkLedger(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: platform93 ledger-check <application-uuid>")
	}
	app, err := uuid.Parse(args[0])
	if err != nil || app == uuid.Nil {
		return errors.New("invalid application ID")
	}
	dsn, err := config.LoadDatabaseURL()
	if err != nil {
		return err
	}
	pool, err := database.OpenRuntime(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	book := ledger.Service{App: &platform.App{DB: &database.Pool{Pool: pool}}}
	enc := json.NewEncoder(out)
	differences := 0
	err = book.Reconcile(database.Application(ctx, app.String()), app, func(d ledger.Difference) error {
		differences++
		return enc.Encode(d)
	})
	if err != nil {
		return err
	}
	if differences != 0 {
		return fmt.Errorf("ledger check found %d discrepancies", differences)
	}
	return nil
}
