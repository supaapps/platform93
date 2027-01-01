package billingrun

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/supaapps/platform93/internal/billingsnapshot"
)

func TestBillingPeriod(t *testing.T) {
	for _, tc := range []struct {
		zone, start, end, instant string
		hours                     int
	}{
		{"", "2024-02-01", "2024-03-01", "2024-02-01T00:00:00Z", 29 * 24},
		{"Europe/Berlin", "2024-03-01", "2024-04-01", "2024-02-29T23:00:00Z", 31*24 - 1},
		{"America/New_York", "2024-11-03", "2024-11-04", "2024-11-03T04:00:00Z", 25},
		{"America/New_York", "2024-03-10", "2024-03-11", "2024-03-10T05:00:00Z", 23},
	} {
		f := Filter{Profile: uuid.New(), Merchant: uuid.New(), Currency: "USD", Zone: tc.zone, Start: tc.start, End: tc.end}
		start, end, err := f.bounds()
		if err != nil || start.Format(time.RFC3339) != tc.instant || end.Sub(start) != time.Duration(tc.hours)*time.Hour {
			t.Fatal(tc, start, end, err)
		}
		f.Start = f.End
		if _, _, err = f.bounds(); err == nil {
			t.Fatal("empty interval")
		}
	}
}

func TestBillingAllocation(t *testing.T) {
	for _, tc := range []struct {
		gross           []int64
		total, captured int64
		want            []int64
	}{
		{[]int64{1, 1}, 2, 1, []int64{1, 0}},
		{[]int64{1, 1, 1}, 3, 2, []int64{1, 0, 1}},
		{[]int64{0, 99, 1}, 100, 100, []int64{0, 99, 1}},
		{[]int64{math.MaxInt64 - 1, 1}, math.MaxInt64, math.MaxInt64 - 1, []int64{math.MaxInt64 - 2, 1}},
	} {
		var items []billingsnapshot.Line
		for _, n := range tc.gross {
			items = append(items, billingsnapshot.Line{Quantity: 1, UnitAmountMinor: n})
		}
		got, err := allocate(items, tc.total, tc.captured)
		if err != nil || !slices.Equal(got, tc.want) {
			t.Fatal(tc, got, err)
		}
	}
	if _, err := allocate([]billingsnapshot.Line{{Quantity: 2, UnitAmountMinor: math.MaxInt64}}, math.MaxInt64, 1); err == nil {
		t.Fatal("overflow accepted")
	}
}

func TestSpreadsheetText(t *testing.T) {
	for _, v := range []string{"=2+2", " -1", "@name", "+2", "\t123", "\rtext", "\ntext", "\ufeff=1", "　＋cmd"} {
		if cell(v) != "'"+v {
			t.Fatal(v)
		}
	}
	if cell("normal, text") != "normal, text" {
		t.Fatal("changed plain text")
	}
}
