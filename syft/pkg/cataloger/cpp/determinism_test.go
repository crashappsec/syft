package cpp

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
)

type conanRC struct{ *strings.Reader }

func (conanRC) Close() error { return nil }

func TestConanLockV1OrderingDeterminism(t *testing.T) {
	const lock = `{
  "graph_lock": {
    "nodes": {
      "0": { "ref": "app/1.0.0", "requires": ["1", "2"] },
      "1": { "ref": "zlib/1.3.1#r1", "package_id": "pid1", "requires": ["2"] },
      "2": { "ref": "openssl/3.2.0#r2", "package_id": "pid2" }
    }
  },
  "version": "0.4"
}`
	var baselinePkgs []string
	var baselineRels []string
	for i := range 50 {
		pkgs, rels, err := parseConanLock(context.Background(), nil, nil, file.NewLocationReadCloser(file.NewLocation("conan.lock"), conanRC{strings.NewReader(lock)}))
		require.NoError(t, err)
		var pIDs []string
		for _, p := range pkgs {
			pIDs = append(pIDs, p.Name+"@"+p.Version+":"+string(p.ID()))
		}
		var rIDs []string
		for _, r := range rels {
			rIDs = append(rIDs, string(r.From.ID())+"->"+string(r.To.ID()))
		}
		if i == 0 {
			baselinePkgs = pIDs
			baselineRels = rIDs
		} else {
			assert.Equal(t, baselinePkgs, pIDs, "iteration %d: conan.lock package order drifted", i)
			assert.Equal(t, baselineRels, rIDs, "iteration %d: conan.lock relationship order drifted", i)
		}
	}
}
