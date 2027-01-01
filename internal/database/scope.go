package database

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type scopeKey struct{}

func Installation(ctx context.Context) context.Context {
	return context.WithValue(ctx, scopeKey{}, "installation")
}

func scoped(ctx context.Context, kind, id string) context.Context {
	parsed, err := uuid.Parse(id)
	if err != nil || parsed == uuid.Nil {
		return context.WithValue(ctx, scopeKey{}, "")
	}
	return context.WithValue(ctx, scopeKey{}, kind+":"+parsed.String())
}

func Application(ctx context.Context, id string) context.Context  { return scoped(ctx, "app", id) }
func Organization(ctx context.Context, id string) context.Context { return scoped(ctx, "org", id) }
func Member(ctx context.Context, id string) context.Context       { return scoped(ctx, "member", id) }

func Bind(ctx context.Context, tx pgx.Tx) error {
	scope, _ := ctx.Value(scopeKey{}).(string)
	_, err := tx.Exec(ctx, "SELECT set_config('platform93.scope',$1,true)", scope)
	return err
}

// Pool applies a transaction-local scope even to single statements. The underlying
// pool is only for infrastructure (River); it has no tenant scope.
type Pool struct{ *pgxpool.Pool }

func (p *Pool) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if err = Bind(ctx, tx); err != nil {
		_ = tx.Rollback(context.Background())
		return nil, fmt.Errorf("bind database scope: %w", err)
	}
	return tx, nil
}

func (p *Pool) Exec(ctx context.Context, sql string, args ...any) (tag pgconn.CommandTag, err error) {
	err = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		var e error
		tag, e = tx.Exec(ctx, sql, args...)
		return e
	})
	return
}

type rowFunc func(...any) error

func (f rowFunc) Scan(dst ...any) error { return f(dst...) }

func (p *Pool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx, err := p.Begin(ctx)
	if err != nil {
		return rowFunc(func(...any) error { return err })
	}
	row := tx.QueryRow(ctx, sql, args...)
	return rowFunc(func(dst ...any) error {
		defer tx.Rollback(context.Background())
		if err := row.Scan(dst...); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
}

type scopedRows struct {
	pgx.Rows
	tx  pgx.Tx
	ctx context.Context
	err error
}

func (p *Pool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx, err := p.Begin(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		_ = tx.Rollback(context.Background())
		return nil, err
	}
	return &scopedRows{Rows: rows, tx: tx, ctx: ctx}, nil
}

func (r *scopedRows) Close() {
	if r.tx == nil {
		return
	}
	r.Rows.Close()
	r.err = r.Rows.Err()
	if r.err != nil {
		_ = r.tx.Rollback(context.Background())
	} else {
		r.err = r.tx.Commit(r.ctx)
	}
	r.tx = nil
}
func (r *scopedRows) Err() error {
	if r.tx != nil {
		return r.Rows.Err()
	}
	return r.err
}
func (r *scopedRows) Next() bool {
	if r.Rows.Next() {
		return true
	}
	r.Close()
	return false
}
func (r *scopedRows) Scan(dst ...any) error {
	err := r.Rows.Scan(dst...)
	if err != nil {
		r.Close()
	}
	return err
}
func (r *scopedRows) Values() ([]any, error) {
	v, err := r.Rows.Values()
	if err != nil {
		r.Close()
	}
	return v, err
}
