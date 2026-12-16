package authorizedentries

import (
	"cmp"
	"slices"

	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
)

type selectorSet map[Selector]struct{}

func selectorSetFromProto(selectors []*types.Selector) selectorSet {
	set := make(selectorSet, len(selectors))
	for _, selector := range selectors {
		set[Selector{Type: selector.Type, Value: selector.Value}] = struct{}{}
	}
	return set
}

// toProto returns the selectors sorted by type and value.
func (set selectorSet) toProto() []*types.Selector {
	selectors := make([]*types.Selector, 0, len(set))
	for s := range set {
		selectors = append(selectors, &types.Selector{Type: s.Type, Value: s.Value})
	}
	slices.SortFunc(selectors, func(a, b *types.Selector) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
	})
	return selectors
}

// Returns true if sub is a subset of whole
func isSubset(sub, whole selectorSet) bool {
	if len(sub) > len(whole) {
		return false
	}
	for s := range sub {
		if _, ok := whole[s]; !ok {
			return false
		}
	}
	return true
}
