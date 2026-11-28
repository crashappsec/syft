package dependency

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/syft/pkg"
)

func TestResolveDeterministicRelationshipOrder(t *testing.T) {
	p1 := pkg.Package{Name: "provider-a", Version: "1.0.0", Type: pkg.NpmPkg}
	p1.SetID()
	p2 := pkg.Package{Name: "provider-b", Version: "2.0.0", Type: pkg.NpmPkg}
	p2.SetID()
	p3 := pkg.Package{Name: "provider-c", Version: "3.0.0", Type: pkg.NpmPkg}
	p3.SetID()
	consumer := pkg.Package{Name: "consumer", Version: "1.0.0", Type: pkg.NpmPkg}
	consumer.SetID()

	spec := func(p pkg.Package) Specification {
		if p.Name == "consumer" {
			return Specification{ProvidesRequires: ProvidesRequires{Requires: []string{"shared-capability"}}}
		}
		return Specification{ProvidesRequires: ProvidesRequires{Provides: []string{"shared-capability"}}}
	}

	pkgs := []pkg.Package{p1, p2, p3, consumer}
	var baseline []string
	for i := range 50 {
		rels := Resolve(spec, pkgs)
		var got []string
		for _, r := range rels {
			got = append(got, string(r.From.ID())+"->"+string(r.To.ID()))
		}
		if i == 0 {
			baseline = got
		} else {
			assert.Equal(t, baseline, got, "iteration %d: dependency.Resolve relationship order drifted", i)
		}
	}
}
