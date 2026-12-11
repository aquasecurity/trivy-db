package vulnsrctest

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/dbtest"
	"github.com/aquasecurity/trivy-db/pkg/types"
)

type Updater interface {
	Update(dir string) (err error)
}

type WantValues struct {
	Key   []string
	Value any
}

type TestUpdateArgs struct {
	Dir        string
	WantValues []WantValues
	WantErr    string
	NoBuckets  [][]string
	// NoKeys are keys that must be missing from buckets that exist.
	NoKeys [][]string
}

func TestUpdate(t *testing.T, vulnsrc Updater, args TestUpdateArgs) {
	t.Helper()

	tempDir := t.TempDir()
	dbPath := db.Path(tempDir)

	err := db.Init(tempDir)
	require.NoError(t, err)
	defer db.Close()

	err = vulnsrc.Update(args.Dir)
	if args.WantErr != "" {
		require.Error(t, err)
		assert.Contains(t, err.Error(), args.WantErr)
		return
	}

	require.NoError(t, err)
	require.NoError(t, db.Close()) // Need to close before dbtest.JSONEq is called
	for _, want := range args.WantValues {
		dbtest.JSONEq(t, dbPath, want.Key, want.Value, want.Key)
	}

	for _, noBucket := range args.NoBuckets {
		dbtest.NoBucket(t, dbPath, noBucket, noBucket)
	}

	for _, noKey := range args.NoKeys {
		dbtest.NoKey(t, dbPath, noKey, noKey)
	}
}

type TestGetArgs struct {
	Fixtures   []string
	WantValues []types.Advisory
	GetParams  db.GetParams
	WantErr    string
}

func TestGet(t *testing.T, vulnsrc db.Getter, args TestGetArgs) {
	t.Helper()

	_ = dbtest.InitDB(t, args.Fixtures)
	defer db.Close()

	got, err := vulnsrc.Get(args.GetParams)

	if args.WantErr != "" {
		require.Error(t, err)
		assert.Contains(t, err.Error(), args.WantErr)
		return
	}

	sort.Slice(got, func(i, j int) bool {
		return got[i].VulnerabilityID < got[j].VulnerabilityID
	})

	require.NoError(t, err)
	assert.Equal(t, args.WantValues, got)
}
