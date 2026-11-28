package ruby

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"
)

type rubyRC struct{ *strings.Reader }

func (rubyRC) Close() error { return nil }

func TestGemSpecMultiFieldLineDeterminism(t *testing.T) {
	const gemspec = `Gem::Specification.new do |s|
  s.name = "demo-gem"
  s.version = "1.2.3"
  s.homepage = "https://example.com"; s.licenses = ["MIT"]
end
`
	dir := t.TempDir()
	specPath := filepath.Join(dir, "demo.gemspec")
	require.NoError(t, os.WriteFile(specPath, []byte(gemspec), 0o600))
	src, err := directorysource.NewFromPath(dir)
	require.NoError(t, err)
	defer func() { _ = src.Close() }()
	resolver, err := src.FileResolver(source.SquashedScope)
	require.NoError(t, err)

	var baseline string
	for i := range 50 {
		pkgs, _, err := parseGemSpecEntries(context.Background(), resolver, nil, file.NewLocationReadCloser(file.NewLocation("demo.gemspec"), rubyRC{strings.NewReader(gemspec)}))
		require.NoError(t, err)
		require.Len(t, pkgs, 1, "iteration %d: gemspec package must not be dropped", i)
		key := pkgs[0].Name + "@" + pkgs[0].Version + ":" + string(pkgs[0].ID())
		if i == 0 {
			baseline = key
		} else {
			assert.Equal(t, baseline, key, "iteration %d: gemspec parse drifted", i)
		}
	}
}
