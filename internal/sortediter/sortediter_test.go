package sortediter

import (
	"cmp"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEntriesDeterministicOrder(t *testing.T) {
	m := map[string]int{"zeta": 3, "alpha": 1, "mu": 2}
	var gotKeys []string
	var gotVals []int
	for k, v := range Entries(m) {
		gotKeys = append(gotKeys, k)
		gotVals = append(gotVals, v)
	}
	assert.Equal(t, []string{"alpha", "mu", "zeta"}, gotKeys)
	assert.Equal(t, []int{1, 2, 3}, gotVals)
	assert.Equal(t, []string{"alpha", "mu", "zeta"}, Keys(m))
}

func TestEntriesFuncOrder(t *testing.T) {
	type key struct {
		a string
		b int
	}
	m := map[key]string{
		{a: "b", b: 1}: "b1",
		{a: "a", b: 2}: "a2",
		{a: "a", b: 1}: "a1",
	}
	var got []string
	for _, v := range EntriesFunc(m, func(x, y key) int {
		if c := cmp.Compare(x.a, y.a); c != 0 {
			return c
		}
		return cmp.Compare(x.b, y.b)
	}) {
		got = append(got, v)
	}
	assert.Equal(t, []string{"a1", "a2", "b1"}, got)
}
