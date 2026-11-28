package sortediter

import (
	"cmp"
	"iter"
	"maps"
	"slices"
)

// Keys returns the keys of m in sorted ascending order.
func Keys[K cmp.Ordered, V any](m map[K]V) []K {
	if len(m) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(m))
}

// Entries yields key/value pairs from m in sorted ascending key order.
func Entries[K cmp.Ordered, V any](m map[K]V) iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		for _, k := range Keys(m) {
			if !yield(k, m[k]) {
				return
			}
		}
	}
}

// EntriesFunc yields key/value pairs from m in the order defined by cmpFn on keys.
func EntriesFunc[K comparable, V any](m map[K]V, cmpFn func(a, b K) int) iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		if len(m) == 0 {
			return
		}
		keys := slices.Collect(maps.Keys(m))
		slices.SortFunc(keys, cmpFn)
		for _, k := range keys {
			if !yield(k, m[k]) {
				return
			}
		}
	}
}
