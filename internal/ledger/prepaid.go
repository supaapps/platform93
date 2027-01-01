package ledger

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Denomination string
type PrepaidAction string

const (
	Currency    Denomination = "currency"
	ServiceUnit Denomination = "service"

	Purchased     PrepaidAction = "purchased"
	Promotional   PrepaidAction = "promotional"
	Adjusted      PrepaidAction = "adjusted"
	Spend         PrepaidAction = "spend"
	prepaidCredit Kind          = "prepaid_credit"
)

var (
	ErrPrepaidAccount = errors.New("prepaid account missing or incompatible")
	ErrHoldDeadline   = errors.New("hold would outlive promotional credit")
	currencyName      = regexp.MustCompile(`^[A-Z]{3}$`)
	decimalAmount     = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

// PrepaidAccount.Unit is the business name, not the journal's namespaced unit.
// Precision is the number of fractional decimal digits, never a float scale.
type PrepaidAccount struct {
	Partition
	Denomination Denomination
	Precision    int
}

func (a PrepaidAccount) LedgerPartition() (Partition, error) {
	p := a.Partition
	if p.ApplicationID == uuid.Nil || p.MerchantID == uuid.Nil || p.SubjectID == uuid.Nil ||
		(p.SubjectType != "user" && p.SubjectType != "workspace") {
		return Partition{}, ErrInvalid
	}
	return a.denominatedPartition()
}

func (a PrepaidAccount) denominatedPartition() (Partition, error) {
	p := a.Partition
	if a.Precision < 0 {
		return Partition{}, ErrInvalid
	}
	switch a.Denomination {
	case Currency:
		if !currencyName.MatchString(p.Unit) || a.Precision > 6 {
			return Partition{}, ErrInvalid
		}
		p.Unit = "MONEY_" + p.Unit
	case ServiceUnit:
		if !unitName.MatchString(p.Unit) || len(p.Unit) > 27 || a.Precision > 18 {
			return Partition{}, ErrInvalid
		}
		p.Unit = "UNIT_" + p.Unit
	default:
		return Partition{}, ErrInvalid
	}
	return p, nil
}

// Atoms parses a positive quantity without rounding, exponent syntax or floats.
func (a PrepaidAccount) Atoms(amount string) (int64, error) {
	if _, err := a.LedgerPartition(); err != nil {
		return 0, err
	}
	return a.quantityAtoms(amount)
}

// ValidateQuantity checks a catalog quantity before a buyer is known.
func ValidateQuantity(denomination Denomination, unit string, precision int, amount string) error {
	a := PrepaidAccount{Partition: Partition{Unit: unit}, Denomination: denomination, Precision: precision}
	if _, err := a.denominatedPartition(); err != nil {
		return err
	}
	_, err := a.quantityAtoms(amount)
	return err
}

func (a PrepaidAccount) quantityAtoms(amount string) (int64, error) {
	if len(amount) > 40 || !decimalAmount.MatchString(amount) {
		return 0, ErrInvalid
	}
	whole, fraction, _ := strings.Cut(amount, ".")
	if len(fraction) > a.Precision {
		return 0, ErrInvalid
	}
	n, err := strconv.ParseInt(whole+fraction+strings.Repeat("0", a.Precision-len(fraction)), 10, 64)
	if err != nil || n <= 0 {
		return 0, ErrInvalid
	}
	return n, nil
}

type PrepaidCommand struct {
	Account                   PrepaidAccount
	Action                    PrepaidAction
	Amount                    string
	ExpiresAt                 time.Time
	IdempotencyKey            string
	ActorType, ActorID        string
	Reason, ExternalReference string
	OrderID, AttemptID        uuid.UUID
}

type PrepaidLot struct {
	ID        uuid.UUID
	Source    PrepaidAction
	Available int64
	ExpiresAt *time.Time
}

type PrepaidBalance struct {
	Available int64
	Lots      []PrepaidLot
}

type Allocation struct {
	LotID  uuid.UUID
	Amount int64
}

func optionalExpiry(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
func prepaidError(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if pg.ConstraintName == "prepaid_expiry" {
			return ErrInvalid
		}
		switch pg.Code {
		case "P9301":
			return ErrCapacity
		case "P9302":
			return ErrHoldDeadline
		}
	}
	return err
}

type prepaidDB interface {
	Begin(context.Context) (pgx.Tx, error)
}

// lockPrepaid always locks the seller-bound profile first, as Post and ApplyHold do.
func lockPrepaid(ctx context.Context, tx pgx.Tx, a PrepaidAccount, configure bool) (Partition, error) {
	p, err := a.LedgerPartition()
	if err != nil {
		return p, err
	}
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM billing_profiles WHERE application_id=$1 AND merchant_id=$2
 AND subject_type=$3 AND subject_id=$4 FOR UPDATE`, p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrUnbound
	}
	if err != nil {
		return p, err
	}
	if configure {
		_, err = tx.Exec(ctx, `INSERT INTO billing_prepaid_units(application_id,merchant_id,denomination,name,precision_digits)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, p.ApplicationID, p.MerchantID, a.Denomination, a.Unit, a.Precision)
		if err != nil {
			return p, err
		}
	}
	var precision int
	var exists bool
	err = tx.QueryRow(ctx, `SELECT precision_digits,EXISTS(SELECT FROM billing_prepaid_accounts WHERE application_id=$1
 AND merchant_id=$2 AND subject_type=$3 AND subject_id=$4 AND unit=$5)
 FROM billing_prepaid_units WHERE application_id=$1 AND merchant_id=$2 AND unit=$5`,
		p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit).Scan(&precision, &exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrPrepaidAccount
	}
	if err != nil {
		return p, err
	}
	if precision != a.Precision || !exists && !configure {
		return p, ErrPrepaidAccount
	}
	if !exists {
		_, err = tx.Exec(ctx, `INSERT INTO billing_prepaid_accounts(application_id,merchant_id,subject_type,subject_id,unit)
 VALUES($1,$2,$3,$4,$5)`, p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit)
	}
	return p, err
}

func (s Service) ConfigurePrepaid(ctx context.Context, a PrepaidAccount) error {
	return configurePrepaid(ctx, s.App.DB, a)
}
func (s Service) ConfigurePrepaidTx(ctx context.Context, tx pgx.Tx, a PrepaidAccount) error {
	return configurePrepaid(ctx, tx, a)
}
func configurePrepaid(ctx context.Context, db prepaidDB, a PrepaidAccount) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		_, err := lockPrepaid(ctx, tx, a, true)
		return err
	})
}

func (s Service) ApplyPrepaid(ctx context.Context, c PrepaidCommand) (uuid.UUID, error) {
	return s.applyPrepaid(ctx, s.App.DB, c)
}

// ApplyPrepaidTx creates one lot or spends compatible lots under a savepoint.
// It does not choose an order strategy, settle an external payment or commit tx.
func (s Service) ApplyPrepaidTx(ctx context.Context, tx pgx.Tx, c PrepaidCommand) (uuid.UUID, error) {
	return s.applyPrepaid(ctx, tx, c)
}
func (s Service) applyPrepaid(ctx context.Context, db prepaidDB, c PrepaidCommand) (uuid.UUID, error) {
	amount, err := c.Account.Atoms(c.Amount)
	if err != nil || strings.TrimSpace(c.IdempotencyKey) == "" || !c.ExpiresAt.IsZero() && c.Action != Promotional {
		return uuid.Nil, ErrInvalid
	}
	entry := Command{Kind: prepaidCredit, From: string(c.Action), To: "customer", Amount: amount,
		IdempotencyKey: "prepaid:" + c.IdempotencyKey, ActorType: c.ActorType, ActorID: c.ActorID,
		Reason: c.Reason, ExternalReference: c.ExternalReference, OrderID: c.OrderID, AttemptID: c.AttemptID}
	switch c.Action {
	case Promotional:
		// PostgreSQL timestamps have microsecond resolution. Normalize before replay.
		entry.prepaidExpiry = c.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !c.ExpiresAt.IsZero() && (entry.prepaidExpiry.IsZero() || entry.prepaidExpiry.Year() > 9999) {
			return uuid.Nil, ErrInvalid
		}
	case Purchased, Adjusted:
	case Spend:
		entry.Kind, entry.From, entry.To = Charge, "customer", "revenue"
	default:
		return uuid.Nil, ErrInvalid
	}
	var id uuid.UUID
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		p, e := lockPrepaid(ctx, tx, c.Account, false)
		if e != nil {
			return e
		}
		entry.Partition = p
		id, e = s.PostTx(ctx, tx, entry)
		return e
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// PrepaidHoldCommand uses business quantities. Reserve and Capture require a
// positive decimal; Release takes no amount. Settlement inherits correlation.
type PrepaidHoldCommand struct {
	Account                   PrepaidAccount
	Action                    HoldAction
	HoldID                    uuid.UUID
	Amount                    string
	TTL                       time.Duration
	OrderID, AttemptID        uuid.UUID
	IdempotencyKey            string
	ActorType, ActorID        string
	Reason, ExternalReference string
}

func (s Service) ApplyPrepaidHold(ctx context.Context, h PrepaidHoldCommand) (HoldResult, error) {
	return s.applyPrepaidHold(ctx, s.App.DB, h)
}

func (s Service) ApplyPrepaidHoldTx(ctx context.Context, tx pgx.Tx, h PrepaidHoldCommand) (HoldResult, error) {
	return s.applyPrepaidHold(ctx, tx, h)
}

func (s Service) applyPrepaidHold(ctx context.Context, db prepaidDB, h PrepaidHoldCommand) (HoldResult, error) {
	hold := HoldCommand{Strategy: Prepaid, Action: h.Action, HoldID: h.HoldID, TTL: h.TTL,
		OrderID: h.OrderID, AttemptID: h.AttemptID, IdempotencyKey: h.IdempotencyKey,
		ActorType: h.ActorType, ActorID: h.ActorID, Reason: h.Reason, ExternalReference: h.ExternalReference}
	if h.Action != Release || h.Amount != "" {
		amount, err := h.Account.Atoms(h.Amount)
		if err != nil {
			return HoldResult{}, err
		}
		hold.Amount = amount
	}
	var result HoldResult
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		p, e := lockPrepaid(ctx, tx, h.Account, false)
		if e != nil {
			return e
		}
		hold.Partition = p
		result, e = s.ApplyHoldTx(ctx, tx, hold)
		return e
	})
	if err != nil {
		return HoldResult{}, err
	}
	return result, nil
}

func (s Service) PrepaidBalance(ctx context.Context, a PrepaidAccount) (PrepaidBalance, error) {
	return readPrepaid(ctx, s.App.DB, a)
}
func (s Service) PrepaidBalanceTx(ctx context.Context, tx pgx.Tx, a PrepaidAccount) (PrepaidBalance, error) {
	return readPrepaid(ctx, tx, a)
}
func readPrepaid(ctx context.Context, db prepaidDB, a PrepaidAccount) (PrepaidBalance, error) {
	var balance PrepaidBalance
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		p, err := lockPrepaid(ctx, tx, a, false)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT lot_id,source,available,expires_at FROM prepaid_available($1,$2,$3,$4,$5,clock_timestamp()) WHERE available>0`,
			p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit)
		if err != nil {
			return err
		}
		balance.Lots, err = pgx.CollectRows(rows, pgx.RowToStructByPos[PrepaidLot])
		if err != nil {
			return err
		}
		for _, lot := range balance.Lots {
			balance.Available += lot.Available
		}
		return nil
	})
	if err != nil {
		return PrepaidBalance{}, err
	}
	return balance, nil
}

// PrepaidAllocationsTx returns the ordered funding of a charge or reservation.
func (s Service) PrepaidAllocationsTx(ctx context.Context, tx pgx.Tx, a PrepaidAccount, entryID uuid.UUID) ([]Allocation, error) {
	p, err := lockPrepaid(ctx, tx, a, false)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT x.lot_id,x.amount FROM billing_prepaid_allocations x
 JOIN billing_ledger_entries e ON e.id=x.entry_id AND e.application_id=x.application_id
 WHERE e.application_id=$1 AND e.merchant_id=$2 AND e.subject_type=$3 AND e.subject_id=$4 AND e.unit=$5
 AND e.id=$6 ORDER BY x.position`, p.ApplicationID, p.MerchantID, p.SubjectType, p.SubjectID, p.Unit, entryID)
	if err != nil {
		return nil, err
	}
	allocations, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Allocation])
	if err == nil && len(allocations) == 0 {
		return nil, ErrOriginal
	}
	return allocations, err
}
