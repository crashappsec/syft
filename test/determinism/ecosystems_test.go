package determinism

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source/directorysource"
)

type manifestFile struct {
	SchemaVersion int            `json:"schema_version"`
	Cases         []manifestCase `json:"cases"`
}

type manifestCase struct {
	ID                  string                       `json:"id"`
	Ecosystem           string                       `json:"ecosystem"`
	Kind                string                       `json:"kind"`
	Check               string                       `json:"check"`
	Fixture             string                       `json:"fixture"`
	Cataloger           string                       `json:"cataloger,omitempty"`
	TargetPackage       []string                     `json:"target_package,omitempty"`
	RequiredProdPackage []string                     `json:"required_prod_package,omitempty"`
	ExcludedDevPackage  []string                     `json:"excluded_dev_package,omitempty"`
	TargetPURL          string                       `json:"target_purl,omitempty"`
	RequiredPackages    []string                     `json:"required_packages,omitempty"`
	RequiredLicenses    map[string][]string          `json:"required_licenses,omitempty"`
	RequiredMetadata    map[string]map[string]string `json:"required_metadata,omitempty"`
	MinPackages         int                          `json:"min_packages,omitempty"`
	MinRelationships    int                          `json:"min_relationships,omitempty"`
}

type pkgSnapshot struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Type     string   `json:"type"`
	PURL     string   `json:"purl"`
	FoundBy  string   `json:"found_by"`
	Licenses []string `json:"licenses"`
	CPEs     []string `json:"cpes"`
	Metadata any      `json:"metadata"`
}

type relSnapshot struct {
	From string `json:"from"`
	To   string `json:"to"`
	Type string `json:"type"`
}

type cdxDoc struct {
	Components []struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
		BOMRef  string `json:"bom-ref"`
	} `json:"components"`
}

func scanIterations(t *testing.T) int {
	t.Helper()
	if raw := os.Getenv("SYFT_DETERMINISM_ITERATIONS"); raw != "" {
		n, err := strconv.Atoi(raw)
		require.NoError(t, err)
		require.Greater(t, n, 1)
		return n
	}
	if testing.Short() {
		return 10
	}
	return 20
}

func fingerprintSBOM(t *testing.T, s *sbom.SBOM) (string, string, map[string]bool, map[string]string, map[string][]string, map[string]map[string]any, int) {
	t.Helper()

	var pkgs []pkgSnapshot
	pkgNames := make(map[string]bool)
	pkgLicenses := make(map[string][]string)
	pkgMetadata := make(map[string]map[string]any)
	for p := range s.Artifacts.Packages.Enumerate() {
		cpes := make([]string, 0, len(p.CPEs))
		for _, c := range p.CPEs {
			cpes = append(cpes, c.Attributes.BindToFmtString())
		}
		sort.Strings(cpes)
		lics := make([]string, 0)
		for _, l := range p.Licenses.ToSlice() {
			if l.SPDXExpression != "" {
				lics = append(lics, l.SPDXExpression)
			}
			if l.Value != "" && l.Value != l.SPDXExpression {
				lics = append(lics, l.Value)
			}
		}
		sort.Strings(lics)
		pkgs = append(pkgs, pkgSnapshot{
			ID:       string(p.ID()),
			Name:     p.Name,
			Version:  p.Version,
			Type:     string(p.Type),
			PURL:     p.PURL,
			FoundBy:  p.FoundBy,
			Licenses: lics,
			CPEs:     cpes,
			Metadata: p.Metadata,
		})
		key := p.Name + "@" + p.Version
		pkgNames[key] = true
		pkgNames[p.Name] = true
		pkgLicenses[key] = append(pkgLicenses[key], lics...)
		if p.Metadata != nil {
			rawMeta, err := json.Marshal(p.Metadata)
			require.NoError(t, err)
			var metaMap map[string]any
			if err := json.Unmarshal(rawMeta, &metaMap); err == nil && metaMap != nil {
				pkgMetadata[key] = metaMap
			}
		}
	}
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		if pkgs[i].Version != pkgs[j].Version {
			return pkgs[i].Version < pkgs[j].Version
		}
		if pkgs[i].PURL != pkgs[j].PURL {
			return pkgs[i].PURL < pkgs[j].PURL
		}
		return pkgs[i].ID < pkgs[j].ID
	})

	var rels []relSnapshot
	for _, r := range s.Relationships {
		rels = append(rels, relSnapshot{
			From: string(r.From.ID()),
			To:   string(r.To.ID()),
			Type: string(r.Type),
		})
	}
	sort.Slice(rels, func(i, j int) bool {
		if rels[i].From != rels[j].From {
			return rels[i].From < rels[j].From
		}
		if rels[i].To != rels[j].To {
			return rels[i].To < rels[j].To
		}
		return rels[i].Type < rels[j].Type
	})

	sbomBytes, err := json.Marshal(struct {
		Packages      []pkgSnapshot `json:"packages"`
		Relationships []relSnapshot `json:"relationships"`
	}{
		Packages:      pkgs,
		Relationships: rels,
	})
	require.NoError(t, err)
	sbomSum := sha256.Sum256(sbomBytes)

	enc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, enc.Encode(&buf, *s))

	var doc cdxDoc
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	type cdxEntry struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
		BOMRef  string `json:"bom_ref"`
	}
	var paired []cdxEntry
	refsByPkg := make(map[string]string)
	for _, c := range doc.Components {
		if c.Type == "file" || (c.PURL == "" && c.Version == "") {
			continue
		}
		require.NotEmpty(t, c.BOMRef, "component %s@%s missing bom-ref", c.Name, c.Version)
		paired = append(paired, cdxEntry{
			Name:    c.Name,
			Version: c.Version,
			PURL:    c.PURL,
			BOMRef:  c.BOMRef,
		})
		refsByPkg[c.Name+"@"+c.Version] = c.BOMRef
	}
	sort.Slice(paired, func(i, j int) bool {
		if paired[i].Name != paired[j].Name {
			return paired[i].Name < paired[j].Name
		}
		if paired[i].Version != paired[j].Version {
			return paired[i].Version < paired[j].Version
		}
		if paired[i].PURL != paired[j].PURL {
			return paired[i].PURL < paired[j].PURL
		}
		return paired[i].BOMRef < paired[j].BOMRef
	})
	cdxBytes, err := json.Marshal(paired)
	require.NoError(t, err)
	cdxSum := sha256.Sum256(cdxBytes)

	return hex.EncodeToString(sbomSum[:]), hex.EncodeToString(cdxSum[:]), pkgNames, refsByPkg, pkgLicenses, pkgMetadata, len(rels)
}

func TestAll21EcosystemsDeterminism(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("manifest.json"))
	require.NoError(t, err)
	var m manifestFile
	require.NoError(t, json.Unmarshal(raw, &m))
	require.NotEmpty(t, m.Cases)

	iterations := scanIterations(t)
	covered := make(map[string]bool)

	baseCtx, err := syft.SetContextLicenseScanner(context.Background(), syft.DefaultCreateSBOMConfig().Licenses)
	require.NoError(t, err)

	for _, tc := range m.Cases {
		tc := tc
		covered[tc.Ecosystem] = true
		t.Run(tc.ID, func(t *testing.T) {
			fixtureDir := filepath.Join("testdata", tc.Fixture)
			require.DirExists(t, fixtureDir)

			var baseSBOM, baseCDX string
			for i := range iterations {
				src, err := directorysource.NewFromPath(fixtureDir)
				require.NoError(t, err)

				cfg := syft.DefaultCreateSBOMConfig()
				cfg.Packages.JavaScript.IncludeDevDependencies = false
				cfg.Packages.JavaScript.SearchRemoteLicenses = false

				s, err := syft.CreateSBOM(baseCtx, src, cfg)
				require.NoError(t, err)
				require.NoError(t, src.Close())

				sbomFP, cdxFP, pkgNames, refsByPkg, pkgLicenses, pkgMetadata, relCount := fingerprintSBOM(t, s)

				if tc.MinPackages > 0 {
					assert.GreaterOrEqual(t, s.Artifacts.Packages.PackageCount(), tc.MinPackages, "iteration %d: too few packages", i)
				}
				if tc.MinRelationships > 0 {
					assert.GreaterOrEqual(t, relCount, tc.MinRelationships, "iteration %d: too few relationships", i)
				}
				if len(tc.TargetPackage) == 2 {
					targetKey := tc.TargetPackage[0] + "@" + tc.TargetPackage[1]
					assert.True(t, pkgNames[targetKey], "iteration %d: missing target package %s", i, targetKey)
					if tc.Check == "changing_reference" {
						assert.NotEmpty(t, refsByPkg[targetKey], "iteration %d: missing CycloneDX bom-ref for %s", i, targetKey)
					}
				}
				if len(tc.RequiredProdPackage) == 2 {
					reqKey := tc.RequiredProdPackage[0] + "@" + tc.RequiredProdPackage[1]
					assert.True(t, pkgNames[reqKey], "iteration %d: missing required prod package %s", i, reqKey)
				}
				if len(tc.ExcludedDevPackage) == 2 {
					exclKey := tc.ExcludedDevPackage[0] + "@" + tc.ExcludedDevPackage[1]
					assert.False(t, pkgNames[exclKey], "iteration %d: dev package %s leaked into prod SBOM", i, exclKey)
				}
				for _, reqPkg := range tc.RequiredPackages {
					assert.True(t, pkgNames[reqPkg], "iteration %d: missing required package %s", i, reqPkg)
				}
				for pkgKey, wantLics := range tc.RequiredLicenses {
					gotLics := pkgLicenses[pkgKey]
					for _, wantLic := range wantLics {
						assert.Contains(t, gotLics, wantLic, "iteration %d: package %s missing required license %q (got %v)", i, pkgKey, wantLic, gotLics)
					}
				}
				for pkgKey, wantFields := range tc.RequiredMetadata {
					gotMeta := pkgMetadata[pkgKey]
					require.NotNil(t, gotMeta, "iteration %d: package %s missing metadata", i, pkgKey)
					for field, wantVal := range wantFields {
						assert.Equal(t, wantVal, gotMeta[field], "iteration %d: package %s metadata.%s mismatch", i, pkgKey, field)
					}
				}

				if i == 0 {
					baseSBOM = sbomFP
					baseCDX = cdxFP
				} else {
					assert.Equal(t, baseSBOM, sbomFP, "iteration %d: Syft SBOM (packages+IDs+CPEs+metadata+relationships) drifted", i)
					assert.Equal(t, baseCDX, cdxFP, "iteration %d: CycloneDX paired (name,version,purl,bom-ref) drifted", i)
				}
			}
		})
	}

	expectedEcosystems := []string{
		"conda", "cpp", "dart", "dotnet", "elixir", "erlang", "golang",
		"haskell", "java", "javascript", "lua", "nix", "ocaml", "perl",
		"php", "prolog", "python", "r", "ruby", "rust", "swift",
	}
	for _, eco := range expectedEcosystems {
		assert.True(t, covered[eco], "ecosystem %q missing from determinism manifest", eco)
	}
}
