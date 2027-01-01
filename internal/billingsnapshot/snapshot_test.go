package billingsnapshot

import (
	"math"
	"testing"
	"time"
)

func TestValidateApprovedLines(t *testing.T) {
	valid := Line{Currency: "EUR", CurrencyExponent: 2, Quantity: 2, Unit: "hour", UnitAmountMinor: 150, TaxBehavior: "inclusive", Description: "Service"}
	if err := validate("EUR", 600, []Line{valid, valid}); err != nil {
		t.Fatal(err)
	}
	if validate("EUR", 0, nil) == nil || validate("EUR", 301, []Line{valid}) == nil {
		t.Fatal("missing or inconsistent lines accepted")
	}
	start := time.Now()
	for name, change := range map[string]func(*Line){
		"missing product":   func(l *Line) { l.PriceID = "price" },
		"missing price":     func(l *Line) { l.ProductID = "product" },
		"blank description": func(l *Line) { l.Description = " " },
		"blank unit":        func(l *Line) { l.Unit = " " },
		"mixed currency":    func(l *Line) { l.Currency = "USD" },
		"mixed exponent":    func(l *Line) { l.CurrencyExponent = 3 },
		"negative price":    func(l *Line) { l.UnitAmountMinor = -1 },
		"zero quantity":     func(l *Line) { l.Quantity = 0 },
		"invalid tax":       func(l *Line) { l.TaxBehavior = "other" },
		"incomplete period": func(l *Line) { l.ServiceStart = &start },
		"empty period":      func(l *Line) { l.ServiceStart = &start; l.ServiceEnd = &start },
		"overflow":          func(l *Line) { l.Quantity = 4; l.UnitAmountMinor = math.MaxInt64/2 + 76 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := valid
			change(&changed)
			if validate("EUR", 600, []Line{valid, changed}) == nil {
				t.Fatal("invalid obligation accepted")
			}
		})
	}
}
