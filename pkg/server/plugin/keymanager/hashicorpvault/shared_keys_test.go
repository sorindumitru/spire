package hashicorpvault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/catalog"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/spiffe/spire/test/plugintest"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeTransitKeys is a transit engine that keeps the keys that are created in
// it, so that several plugins can share them.
type fakeTransitKeys struct {
	mu   sync.Mutex
	now  time.Time
	keys map[string]fakeTransitKey
}

type fakeTransitKey struct {
	publicKeyPEM string
	creationTime time.Time
}

func (f *fakeTransitKeys) configure(fakeServer *FakeVaultServerConfig) {
	fakeServer.CreateKeyReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			pkixBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			f.mu.Lock()
			defer f.mu.Unlock()
			// Each key is created later than the previous one.
			f.now = f.now.Add(time.Second)
			f.keys[r.PathValue("id")] = fakeTransitKey{
				publicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixBytes})),
				creationTime: f.now,
			}
			w.WriteHeader(http.StatusOK)
		}
	}
	fakeServer.DeleteKeyReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			delete(f.keys, r.PathValue("id"))
			w.WriteHeader(http.StatusNoContent)
		}
	}
	fakeServer.GetKeysReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.keys) == 0 {
				// Vault responds to listing an empty path with a 404.
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"errors":[]}`))
				return
			}
			names := make([]string, 0, len(f.keys))
			for name := range f.keys {
				names = append(names, name)
			}
			sort.Strings(names)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": names}})
		}
	}
	fakeServer.GetKeyReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			name := r.PathValue("id")
			key, ok := f.keys[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"errors":[]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"name": name,
				"type": "ecdsa-p256",
				"keys": map[string]any{"1": map[string]any{
					"creation_time": key.creationTime.Format(time.RFC3339Nano),
					"name":          "P-256",
					"public_key":    key.publicKeyPEM,
				}},
				"latest_version": 1,
			}})
		}
	}
}

func (f *fakeTransitKeys) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, 0, len(f.keys))
	for name := range f.keys {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// TestKeysSharedBetweenServers covers servers that use the same key
// identifier, and therefore the same keys: a server must find the keys that
// another server generated after it loaded its own.
func TestKeysSharedBetweenServers(t *testing.T) {
	ctx := context.Background()

	transit := &fakeTransitKeys{
		now:  time.Date(2024, 9, 16, 18, 0, 0, 0, time.UTC),
		keys: make(map[string]fakeTransitKey),
	}
	fakeServer := setupSuccessFakeVaultServer("transit")
	transit.configure(fakeServer)

	s, addr, err := fakeServer.NewTLSServer()
	require.NoError(t, err)
	s.Start()
	defer s.Close()

	keyIdentifierFile := createKeyIdentifierFile(t)
	loadPlugin := func() keymanager.KeyManager {
		km := new(keymanager.V1)
		plugintest.Load(t, builtin(New()), km,
			plugintest.Configure(getTestConfigureRequest(t, fmt.Sprintf("https://%v/", addr), keyIdentifierFile, testTokenAuthConfigTpl)),
			plugintest.CoreConfig(catalog.CoreConfig{
				TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
			}),
		)
		return km
	}
	publicKey := func(key keymanager.Key) []byte {
		pkixBytes, err := x509.MarshalPKIXPublicKey(key.Public())
		require.NoError(t, err)
		return pkixBytes
	}

	// Both servers start before any key exists.
	server1 := loadPlugin()
	server2 := loadPlugin()

	_, err = server2.GetKey(ctx, "x509-CA-1-A")
	require.Equal(t, codes.NotFound, status.Code(err))

	// A key that a server generates is found by the other one.
	generated, err := server1.GenerateKey(ctx, "x509-CA-1-A", keymanager.ECP256)
	require.NoError(t, err)

	found, err := server2.GetKey(ctx, "x509-CA-1-A")
	require.NoError(t, err)
	require.Equal(t, publicKey(generated), publicKey(found))

	// Other key IDs are not affected.
	_, err = server2.GetKey(ctx, "x509-CA-1-B")
	require.Equal(t, codes.NotFound, status.Code(err))

	// When a server generates a new key under the same key ID, the other one
	// gets the new key, also while Vault still has the previous one.
	transit.mu.Lock()
	previous := maps.Clone(transit.keys)
	transit.mu.Unlock()

	regenerated, err := server2.GenerateKey(ctx, "x509-CA-1-A", keymanager.ECP256)
	require.NoError(t, err)
	require.NotEqual(t, publicKey(generated), publicKey(regenerated))

	transit.mu.Lock()
	maps.Copy(transit.keys, previous)
	transit.mu.Unlock()
	require.Len(t, transit.names(), 2)

	found, err = server1.GetKey(ctx, "x509-CA-1-A")
	require.NoError(t, err)
	require.Equal(t, publicKey(regenerated), publicKey(found))

	// The server that generated the key keeps using it.
	found, err = server2.GetKey(ctx, "x509-CA-1-A")
	require.NoError(t, err)
	require.Equal(t, publicKey(regenerated), publicKey(found))

	// A server that starts later loads the newest key as well.
	server3 := loadPlugin()
	found, err = server3.GetKey(ctx, "x509-CA-1-A")
	require.NoError(t, err)
	require.Equal(t, publicKey(regenerated), publicKey(found))
}

// TestGetKeyUsesLoadedKeyWhenVaultIsUnavailable makes sure that a key that is
// already loaded keeps being served when Vault cannot be reached.
func TestGetKeyUsesLoadedKeyWhenVaultIsUnavailable(t *testing.T) {
	ctx := context.Background()

	var failing bool
	var mu sync.Mutex
	transit := &fakeTransitKeys{
		now:  time.Date(2024, 9, 16, 18, 0, 0, 0, time.UTC),
		keys: make(map[string]fakeTransitKey),
	}
	fakeServer := setupSuccessFakeVaultServer("transit")
	transit.configure(fakeServer)
	list := fakeServer.GetKeysReqHandler(0, nil)
	fakeServer.GetKeysReqHandler = func(int, []byte) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			fail := failing
			mu.Unlock()
			if fail {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"errors":["ohno"]}`))
				return
			}
			list(w, r)
		}
	}

	s, addr, err := fakeServer.NewTLSServer()
	require.NoError(t, err)
	s.Start()
	defer s.Close()

	km := new(keymanager.V1)
	plugintest.Load(t, builtin(New()), km,
		plugintest.Configure(getTestConfigureRequest(t, fmt.Sprintf("https://%v/", addr), createKeyIdentifierFile(t), testTokenAuthConfigTpl)),
		plugintest.CoreConfig(catalog.CoreConfig{
			TrustDomain: spiffeid.RequireTrustDomainFromString("example.org"),
		}),
	)

	generated, err := km.GenerateKey(ctx, "x509-CA-1-A", keymanager.ECP256)
	require.NoError(t, err)

	mu.Lock()
	failing = true
	mu.Unlock()

	found, err := km.GetKey(ctx, "x509-CA-1-A")
	require.NoError(t, err)
	require.Equal(t, generated.Public(), found.Public())

	_, err = km.GetKey(ctx, "x509-CA-1-B")
	require.Equal(t, codes.Internal, status.Code(err))
}
