package python

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

type strRC struct{ *strings.Reader }

func (strRC) Close() error { return nil }

func TestUvLockMultiKeySourceDeterminism(t *testing.T) {
	const uvLock = `version = 1
revision = 1
requires-python = ">=3.11"

[[package]]
name = "demo-pkg"
version = "1.2.3"
source = { registry = "https://pypi.org/simple", extra = "https://mirror.example/simple", alt = "https://alt.example/simple" }
`
	parser := newUvLockParser(DefaultCatalogerConfig())
	var baselineID string
	for i := range 50 {
		pkgs, _, err := parser.parseUvLock(context.Background(), nil, nil, file.NewLocationReadCloser(file.NewLocation("uv.lock"), strRC{strings.NewReader(uvLock)}))
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		id := string(pkgs[0].ID())
		if i == 0 {
			baselineID = id
		} else {
			assert.Equal(t, baselineID, id, "iteration %d: uv.lock package ID drifted", i)
		}
		meta, ok := pkgs[0].Metadata.(pkg.PythonUvLockEntry)
		require.True(t, ok)
		assert.Equal(t, "https://pypi.org/simple", meta.Index)
	}
}
