package javascript

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func TestYarnBerryMissingPackageAndChangingReferenceDeterminism(t *testing.T) {
	const missingLock = `__metadata:
  version: 8
  cacheKey: 10c0

"missing-package-repro@workspace:.":
  version: 0.0.0-use.local
  resolution: "missing-package-repro@workspace:."
  dependencies:
    dev-tool: "npm:^1.0.0"
    parser: "npm:^1.0.0"
  languageName: unknown
  linkType: soft

"parser@npm:^1.0.0":
  version: 1.0.0
  resolution: "parser@npm:1.0.0"
  dependencies:
    helper: "npm:^1.0.0"
  languageName: node
  linkType: hard

"parser@npm:^2.0.0":
  version: 2.0.0
  resolution: "parser@npm:2.0.0"
  languageName: node
  linkType: hard

"dev-tool@npm:^1.0.0":
  version: 1.0.0
  resolution: "dev-tool@npm:1.0.0"
  dependencies:
    helper: "npm:^1.0.0"
    parser: "npm:^2.0.0"
  languageName: node
  linkType: hard

"helper@npm:^1.0.0":
  version: 1.0.0
  resolution: "helper@npm:1.0.0"
  languageName: node
  linkType: hard
`
	const changingLock = `__metadata:
  version: 8
  cacheKey: 10c0

"resolve@npm:^1.22.0":
  version: 1.22.8
  resolution: "resolve@npm:1.22.8"
  checksum: 10c0/resolvenpm
  languageName: node
  linkType: hard

"resolve@patch:resolve@npm%3A^1.22.0#optional!builtin<compat/resolve>":
  version: 1.22.8
  resolution: "resolve@patch:resolve@npm%3A1.22.8#optional!builtin<compat/resolve>::version=1.22.8&hash=c3c19d"
  checksum: 10c0/resolvepatch
  languageName: node
  linkType: hard
`

	prodDeps := map[string]string{"parser": "^1.0.0"}
	devDeps := map[string]string{"dev-tool": "^1.0.0"}

	var baselineID string
	for i := range 50 {
		yarnPkgs, err := parseYarnLockYaml(nopCloser(missingLock))
		require.NoError(t, err)
		devOnly := findDevOnlyPkgs(yarnPkgs, prodDeps, devDeps)
		assert.False(t, devOnly["helper"], "iteration %d: helper must remain production-reachable", i)
		assert.True(t, devOnly["dev-tool"], "iteration %d: dev-tool must be dev-only", i)

		adapter := newGenericYarnLockAdapter(DefaultCatalogerConfig())
		pkgs, _, err := adapter.parseYarnLock(context.Background(), nil, nil, file.NewLocationReadCloser(file.NewLocation("yarn.lock"), nopCloser(changingLock)))
		require.NoError(t, err)
		require.Len(t, pkgs, 1, "iteration %d: expected exactly 1 resolve@1.22.8 package", i)
		id := string(pkgs[0].ID())
		if i == 0 {
			baselineID = id
		} else {
			assert.Equal(t, baselineID, id, "iteration %d: resolve@1.22.8 package ID drifted", i)
		}
		meta, ok := pkgs[0].Metadata.(pkg.YarnLockEntry)
		require.True(t, ok)
		assert.Equal(t, "resolve@npm:1.22.8", meta.Resolved)
	}
}

func TestBunLockMultiVersionProdReachabilityDeterminism(t *testing.T) {
	const bunLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "bun-repro",
      "dependencies": {
        "parser": "^1.0.0"
      },
      "devDependencies": {
        "dev-tool": "^1.0.0"
      }
    }
  },
  "packages": {
    "parser": ["parser@1.0.0", "", { "dependencies": { "helper": "^1.0.0" } }, "sha512-p1"],
    "dev-tool/parser": ["parser@2.0.0", "", {}, "sha512-p2"],
    "dev-tool": ["dev-tool@1.0.0", "", { "dependencies": { "helper": "^1.0.0", "parser": "^2.0.0" } }, "sha512-dt"],
    "helper": ["helper@1.0.0", "", {}, "sha512-hlp"]
  }
}`
	adapter := newGenericBunLockAdapter(DefaultCatalogerConfig())
	for i := range 50 {
		pkgs, _, err := adapter.parseBunLock(context.Background(), nil, nil, file.NewLocationReadCloser(file.NewLocation("bun.lock"), nopCloser(bunLock)))
		require.NoError(t, err)
		names := map[string]bool{}
		for _, p := range pkgs {
			names[p.Name+"@"+p.Version] = true
		}
		assert.True(t, names["helper@1.0.0"], "iteration %d: helper@1.0.0 randomly excluded from bun.lock", i)
		assert.True(t, names["parser@1.0.0"], "iteration %d: parser@1.0.0 missing", i)
		assert.False(t, names["dev-tool@1.0.0"], "iteration %d: dev-tool@1.0.0 should be excluded", i)
	}
}

type stringReadCloser struct{ *strings.Reader }

func (stringReadCloser) Close() error { return nil }

func nopCloser(s string) stringReadCloser { return stringReadCloser{strings.NewReader(s)} }
