package jobs

import (
	"context"
	"time"

	"github.com/riverqueue/river"
	"github.com/supaapps/platform93/internal/database"
	"github.com/supaapps/platform93/internal/ledger"
)

type holdExpiryArgs struct{}

func (holdExpiryArgs) Kind() string { return "platform93_local_hold_expiry" }

type holdExpiryWorker struct {
	river.WorkerDefaults[holdExpiryArgs]
	runner *Runner
}

func (w *holdExpiryWorker) Work(ctx context.Context, _ *river.Job[holdExpiryArgs]) error {
	_, err := (ledger.Service{App: w.runner.app}).ExpireDue(database.Installation(ctx), 100)
	return err
}

func holdExpirySchedule() *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(10*time.Second), func() (river.JobArgs, *river.InsertOpts) {
		return holdExpiryArgs{}, nil
	}, &river.PeriodicJobOpts{ID: "platform93-local-hold-expiry", RunOnStart: true})
}
