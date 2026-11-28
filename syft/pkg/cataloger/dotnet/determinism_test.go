package dotnet

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDepsJSONMultiTargetMergeDeterminism(t *testing.T) {
	doc := depsJSON{
		Targets: map[string]map[string]depsTarget{
			".NETCoreApp,Version=v8.0": {
				"Example.Lib/1.0.0": {
					Runtime: map[string]map[string]string{
						"lib/net8.0/Example.Lib.dll": {},
						"lib/net6.0/Example.Lib.dll": {},
					},
				},
			},
			".NETCoreApp,Version=v8.0/linux-x64": {
				"Example.Lib/1.0.0": {
					Runtime: map[string]map[string]string{
						"runtimes/linux-x64/lib/net8.0/Example.Lib.dll": {},
					},
				},
			},
		},
		Libraries: map[string]depsLibrary{
			"Example.Lib/1.0.0": {Type: "package", Path: "example.lib/1.0.0"},
		},
	}

	var baseline string
	for i := range 50 {
		logical := getLogicalDepsJSON(doc, nil)
		got := logical.PackagesByNameVersion["Example.Lib/1.0.0"].RuntimePathsByRelativeDLLPath["Example.Lib.dll"]
		if i == 0 {
			baseline = got
		} else {
			assert.Equal(t, baseline, got, "iteration %d: runtime DLL path selection drifted", i)
		}
		assert.Equal(t, "lib/net6.0/Example.Lib.dll", got)
	}
}
