package jobs

import (
	"context"
	"time"

	"github.com/riverqueue/river"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/httpapi"
	"github.com/supaapps/platform93/internal/ledger"
)

type holdExpiryArgs struct{}

type cardReconciliationArgs struct{}

func (cardReconciliationArgs) Kind() string { return "platform93_card_reconciliation" }

type cardReconciliationWorker struct {
	river.WorkerDefaults[cardReconciliationArgs]
	runner *Runner
}

func (w *cardReconciliationWorker) Work(ctx context.Context, _ *river.Job[cardReconciliationArgs]) error {
	return httpapi.RunCardReconciliation(database.Installation(ctx), w.runner.app)
}

func (holdExpiryArgs) Kind() string { return "platform93_local_hold_expiry" }

type holdExpiryWorker struct {
	river.WorkerDefaults[holdExpiryArgs]
	runner *Runner
}

func (w *holdExpiryWorker) Work(ctx context.Context, _ *river.Job[holdExpiryArgs]) error {
	book := ledger.Service{App: w.runner.app}
	ctx = database.Installation(ctx)
	if _, err := book.ExpireDue(ctx, 100); err != nil {
		return err
	}
	return book.NotifyExpiredCredits(ctx, 100)
}

func holdExpirySchedule() *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(10*time.Second), func() (river.JobArgs, *river.InsertOpts) {
		return holdExpiryArgs{}, nil
	}, &river.PeriodicJobOpts{ID: "platform93-local-hold-expiry", RunOnStart: true})
}
