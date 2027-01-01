package jobs

import (
	"context"
	"time"

	"github.com/riverqueue/river"
	"github.com/supaapps/platform93/internal/database"
)

type overdueArgs struct{}

func (overdueArgs) Kind() string { return "platform93_postpaid_overdue" }

type overdueWorker struct {
	river.WorkerDefaults[overdueArgs]
	runner *Runner
}

func (w *overdueWorker) Work(ctx context.Context, _ *river.Job[overdueArgs]) error {
	_, err := w.runner.app.SweepOverdue(database.Installation(ctx), 100)
	return err
}

func overdueSchedule() *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(time.Minute), func() (river.JobArgs, *river.InsertOpts) {
		return overdueArgs{}, nil
	}, &river.PeriodicJobOpts{ID: "platform93-postpaid-overdue", RunOnStart: true})
}
