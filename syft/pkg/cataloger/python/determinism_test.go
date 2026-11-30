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
	tests := []struct {
		name      string
		source    string
		wantIndex string
	}{
		{
			name:      "url with subdirectory selects url over subdirectory",
			source:    `{ url = "https://example.com/project.tar.gz", subdirectory = "python" }`,
			wantIndex: "https://example.com/project.tar.gz",
		},
		{
			name:      "git with subdirectory selects git over subdirectory",
			source:    `{ git = "https://github.com/example/repo.git?rev=abcdef1", subdirectory = "packages/sub" }`,
			wantIndex: "https://github.com/example/repo.git?rev=abcdef1",
		},
		{
			name:      "registry with subdirectory selects registry",
			source:    `{ registry = "https://pypi.org/simple", subdirectory = "ignored" }`,
			wantIndex: "https://pypi.org/simple",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uvLock := "version = 1\nrevision = 1\nrequires-python = \">=3.11\"\n\n[[package]]\nname = \"demo-pkg\"\nversion = \"1.2.3\"\nsource = " + tt.source + "\n"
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
				assert.Equal(t, tt.wantIndex, meta.Index, "iteration %d: unexpected uv.lock index", i)
			}
		})
	}
}
