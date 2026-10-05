package manager

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/spiffe/spire/proto/private/server/journal"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// poolTest runs two managers that share a datastore, a KeyManager and a key
// pool slot, like two server instances with ca_key_slots = 1.
type poolTest struct {
	*managerTest

	a, b     *Manager
	caA, caB *fakeCA
}

func newPoolManager(t *testing.T, test *managerTest) (*Manager, *fakeCA) {
	fakeCA := &fakeCA{taintedAuthoritiesCh: make(chan []*x509.Certificate, 1)}
	config := test.selfSignedConfig()
	config.CA = fakeCA
	config.CAKeySlots = 1
	m, err := NewManager(context.Background(), config)
	require.NoError(t, err)
	return m, fakeCA
}

// bootstrap prepares and activates the first keys, as the rotator does when
// a server starts without any.
func bootstrap(ctx context.Context, m *Manager) error {
	if err := m.PrepareX509CA(ctx); err != nil {
		return err
	}
	m.ActivateX509CA(ctx)
	if err := m.PrepareJWTKey(ctx); err != nil {
		return err
	}
	m.ActivateJWTKey(ctx)
	if err := m.PrepareWITKey(ctx); err != nil {
		return err
	}
	m.ActivateWITKey(ctx)
	return nil
}

// setupPoolTest starts instance A, has it create the keys, and then starts
// instance B, which must load them.
func setupPoolTest(t *testing.T) *poolTest {
	test := setupTest(t)
	test.cat.SetUpstreamAuthority(nil)

	a, caA := newPoolManager(t, test)
	require.NotZero(t, a.journal.getCAJournalID(), "instance A did not create the shared journal")
	require.NoError(t, bootstrap(context.Background(), a))

	b, caB := newPoolManager(t, test)
	require.Equal(t, a.journal.getCAJournalID(), b.journal.getCAJournalID(), "instances do not share the journal")

	p := &poolTest{managerTest: test, a: a, b: b, caA: caA, caB: caB}
	p.requireSameKeys(t)
	return p
}

// requireSameKeys asserts that both instances hold the same keys in the same
// slots, that every key matches the one the KeyManager has for the slot, and
// that the current keys are the ones the journal and the CA have as active.
func (p *poolTest) requireSameKeys(t *testing.T) {
	ctx := context.Background()

	requireKMKey := func(keyID string, publicKey crypto.PublicKey) {
		key, err := p.km.GetKey(ctx, keyID)
		require.NoError(t, err)
		require.True(t, publicKeyEqual(publicKey, key.Public()), "KeyManager key %q does not match", keyID)
	}

	entries := p.journalEntries(t)

	require.Equal(t, "x509-CA-1-"+p.a.currentX509CA.id, p.a.currentX509CA.KmKeyID())
	require.Equal(t, "JWT-Signer-1-"+p.a.currentJWTKey.id, p.a.currentJWTKey.KmKeyID())
	require.Equal(t, "WIT-Signer-1-"+p.a.currentWITKey.id, p.a.currentWITKey.KmKeyID())

	for _, m := range []*Manager{p.a, p.b} {
		require.NotEqual(t, m.currentX509CA.id, m.nextX509CA.id)
		require.NotEqual(t, m.currentJWTKey.id, m.nextJWTKey.id)
		require.NotEqual(t, m.currentWITKey.id, m.nextWITKey.id)
	}

	// X509 CA
	require.False(t, p.a.currentX509CA.IsEmpty())
	require.Equal(t, p.a.currentX509CA.id, p.b.currentX509CA.id)
	require.Equal(t, p.a.currentX509CA.AuthorityID(), p.b.currentX509CA.AuthorityID())
	require.Equal(t, p.a.currentX509CA.AuthorityID(), activeX509Authority(entries))
	for _, m := range []*Manager{p.a, p.b} {
		x509CA := m.currentX509CA.x509CA
		require.True(t, publicKeyEqual(x509CA.Certificate.PublicKey, x509CA.Signer.Public()), "X509 CA key does not match its certificate")
		requireKMKey(m.currentX509CA.KmKeyID(), x509CA.Certificate.PublicKey)
	}
	require.Same(t, p.a.currentX509CA.x509CA, p.caA.X509CA())
	require.Same(t, p.b.currentX509CA.x509CA, p.caB.X509CA())

	require.Equal(t, p.a.nextX509CA.IsEmpty(), p.b.nextX509CA.IsEmpty())
	if !p.a.nextX509CA.IsEmpty() {
		require.Equal(t, p.a.nextX509CA.AuthorityID(), p.b.nextX509CA.AuthorityID())
		for _, m := range []*Manager{p.a, p.b} {
			requireKMKey(m.nextX509CA.KmKeyID(), m.nextX509CA.x509CA.Certificate.PublicKey)
		}
	}

	// JWT key
	require.False(t, p.a.currentJWTKey.IsEmpty())
	require.Equal(t, p.a.currentJWTKey.id, p.b.currentJWTKey.id)
	require.Equal(t, p.a.currentJWTKey.AuthorityID(), p.b.currentJWTKey.AuthorityID())
	for _, m := range []*Manager{p.a, p.b} {
		requireKMKey(m.currentJWTKey.KmKeyID(), m.currentJWTKey.jwtKey.Signer.Public())
	}
	require.Same(t, p.a.currentJWTKey.jwtKey, p.caA.JWTKey())
	require.Same(t, p.b.currentJWTKey.jwtKey, p.caB.JWTKey())

	require.Equal(t, p.a.nextJWTKey.IsEmpty(), p.b.nextJWTKey.IsEmpty())
	if !p.a.nextJWTKey.IsEmpty() {
		require.Equal(t, p.a.nextJWTKey.AuthorityID(), p.b.nextJWTKey.AuthorityID())
		for _, m := range []*Manager{p.a, p.b} {
			requireKMKey(m.nextJWTKey.KmKeyID(), m.nextJWTKey.jwtKey.Signer.Public())
		}
	}

	// WIT key
	require.False(t, p.a.currentWITKey.IsEmpty())
	require.Equal(t, p.a.currentWITKey.id, p.b.currentWITKey.id)
	require.Equal(t, p.a.currentWITKey.AuthorityID(), p.b.currentWITKey.AuthorityID())
	for _, m := range []*Manager{p.a, p.b} {
		requireKMKey(m.currentWITKey.KmKeyID(), m.currentWITKey.witKey.Signer.Public())
	}
	require.Same(t, p.a.currentWITKey.witKey, p.caA.WITKey())
	require.Same(t, p.b.currentWITKey.witKey, p.caB.WITKey())

	require.Equal(t, p.a.nextWITKey.IsEmpty(), p.b.nextWITKey.IsEmpty())
	if !p.a.nextWITKey.IsEmpty() {
		require.Equal(t, p.a.nextWITKey.AuthorityID(), p.b.nextWITKey.AuthorityID())
		for _, m := range []*Manager{p.a, p.b} {
			requireKMKey(m.nextWITKey.KmKeyID(), m.nextWITKey.witKey.Signer.Public())
		}
	}
}

func (p *poolTest) journalEntries(t *testing.T) *journal.Entries {
	caJournal, err := p.ds.FetchNamedCAJournal(context.Background(), "key-pool-1")
	require.NoError(t, err)
	entries := new(journal.Entries)
	require.NoError(t, proto.Unmarshal(caJournal.Data, entries))
	return entries
}

func activeX509Authority(entries *journal.Entries) string {
	var active string
	for _, entry := range entries.X509CAs {
		if entry.Status == journal.Status_ACTIVE {
			active = entry.AuthorityId
		}
	}
	return active
}

func countStatus[E interface{ GetStatus() journal.Status }](entries []E, status journal.Status) int {
	count := 0
	for _, entry := range entries {
		if entry.GetStatus() == status {
			count++
		}
	}
	return count
}

func TestPoolModeInstancesBootstrappingTogetherShareKeys(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.cat.SetUpstreamAuthority(nil)

	// Both instances start before any key or journal exists.
	a, caA := newPoolManager(t, test)
	b, caB := newPoolManager(t, test)
	require.NotZero(t, a.journal.getCAJournalID())
	require.Equal(t, a.journal.getCAJournalID(), b.journal.getCAJournalID(), "instances do not share the journal")

	errs := make(chan error, 2)
	for _, m := range []*Manager{a, b} {
		go func() { errs <- bootstrap(ctx, m) }()
	}
	require.NoError(t, <-errs)
	require.NoError(t, <-errs)

	p := &poolTest{managerTest: test, a: a, b: b, caA: caA, caB: caB}
	p.requireSameKeys(t)

	entries := p.journalEntries(t)
	require.Len(t, entries.X509CAs, 1)
	require.Len(t, entries.JwtKeys, 1)
	require.Len(t, entries.WitKeys, 1)
	require.Equal(t, 1, countStatus(entries.X509CAs, journal.Status_ACTIVE))
	require.Equal(t, 1, countStatus(entries.JwtKeys, journal.Status_ACTIVE))
	require.Equal(t, 1, countStatus(entries.WitKeys, journal.Status_ACTIVE))

	caJournals, err := test.ds.ListCAJournalsForTesting(ctx)
	require.NoError(t, err)
	require.Len(t, caJournals, 1)

	bundle := test.fetchBundle(ctx)
	require.Len(t, bundle.RootCas, 1)
	require.Len(t, bundle.JwtSigningKeys, 1)
	require.Len(t, bundle.WitSigningKeys, 1)
}

func TestPoolModeSlotsAreUpdatedInPlace(t *testing.T) {
	ctx := context.Background()

	test := setupTest(t)
	test.cat.SetUpstreamAuthority(nil)
	a, _ := newPoolManager(t, test)

	// The rotator looks at the slots it got before preparing a key to decide
	// what to do next, so they must reflect what was prepared.
	x509CA, jwtKey, witKey := a.GetCurrentX509CASlot(), a.GetCurrentJWTKeySlot(), a.GetCurrentWITKeySlot()
	require.True(t, x509CA.IsEmpty())
	require.True(t, jwtKey.IsEmpty())
	require.True(t, witKey.IsEmpty())

	require.NoError(t, bootstrap(ctx, a))
	require.False(t, x509CA.IsEmpty())
	require.False(t, jwtKey.IsEmpty())
	require.False(t, witKey.IsEmpty())
	require.Same(t, x509CA, a.GetCurrentX509CASlot())
	require.Same(t, jwtKey, a.GetCurrentJWTKeySlot())
	require.Same(t, witKey, a.GetCurrentWITKeySlot())

	// The same goes for an instance that gets the keys from the journal.
	b, _ := newPoolManager(t, test)
	nextX509CA, nextJWTKey, nextWITKey := b.GetNextX509CASlot(), b.GetNextJWTKeySlot(), b.GetNextWITKeySlot()
	require.NoError(t, a.PrepareX509CA(ctx))
	require.NoError(t, a.PrepareJWTKey(ctx))
	require.NoError(t, a.PrepareWITKey(ctx))
	require.NoError(t, b.SyncFromJournal(ctx))
	require.False(t, nextX509CA.IsEmpty())
	require.False(t, nextJWTKey.IsEmpty())
	require.False(t, nextWITKey.IsEmpty())

	require.NoError(t, a.RotateX509CA(ctx))
	a.RotateJWTKey(ctx)
	a.RotateWITKey(ctx)
	require.NoError(t, b.SyncFromJournal(ctx))
	require.Same(t, nextX509CA, b.GetCurrentX509CASlot())
	require.Same(t, nextJWTKey, b.GetCurrentJWTKeySlot())
	require.Same(t, nextWITKey, b.GetCurrentWITKeySlot())
	require.False(t, nextX509CA.IsEmpty())
}

func TestPoolModeKeysFollowRotationByAnotherInstance(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	// Rotate back and forth so each instance drives a rotation into each
	// slot while the other one follows through the journal.
	for i, step := range []struct{ driver, follower *Manager }{
		{driver: p.a, follower: p.b},
		{driver: p.b, follower: p.a},
		{driver: p.b, follower: p.a},
		{driver: p.a, follower: p.b},
	} {
		before := step.driver.currentX509CA.AuthorityID()

		require.NoError(t, step.driver.PrepareX509CA(ctx), "step %d", i)
		require.NoError(t, step.driver.PrepareJWTKey(ctx), "step %d", i)
		require.NoError(t, step.driver.PrepareWITKey(ctx), "step %d", i)
		require.NoError(t, step.follower.SyncFromJournal(ctx), "step %d", i)
		p.requireSameKeys(t)
		require.False(t, step.follower.nextX509CA.IsEmpty(), "step %d", i)
		require.False(t, step.follower.nextJWTKey.IsEmpty(), "step %d", i)
		require.False(t, step.follower.nextWITKey.IsEmpty(), "step %d", i)

		require.NoError(t, step.driver.RotateX509CA(ctx), "step %d", i)
		step.driver.RotateJWTKey(ctx)
		step.driver.RotateWITKey(ctx)
		require.NoError(t, step.follower.SyncFromJournal(ctx), "step %d", i)
		p.requireSameKeys(t)
		require.NotEqual(t, before, step.follower.currentX509CA.AuthorityID(), "step %d", i)
		require.True(t, step.follower.nextX509CA.IsEmpty(), "step %d", i)

		entries := p.journalEntries(t)
		require.Equal(t, 1, countStatus(entries.X509CAs, journal.Status_ACTIVE), "step %d", i)
		require.Equal(t, 1, countStatus(entries.JwtKeys, journal.Status_ACTIVE), "step %d", i)
		require.Equal(t, 1, countStatus(entries.WitKeys, journal.Status_ACTIVE), "step %d", i)
		require.Zero(t, countStatus(entries.X509CAs, journal.Status_PREPARED), "step %d", i)
	}
}

func TestPoolModePrepareAdoptsKeysPreparedByAnotherInstance(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	require.NoError(t, p.a.PrepareX509CA(ctx))
	require.NoError(t, p.a.PrepareJWTKey(ctx))
	require.NoError(t, p.a.PrepareWITKey(ctx))

	// B has not synced, so it also tries to prepare. It must load what A
	// prepared rather than generating over it.
	require.NoError(t, p.b.PrepareX509CA(ctx))
	require.NoError(t, p.b.PrepareJWTKey(ctx))
	require.NoError(t, p.b.PrepareWITKey(ctx))
	p.requireSameKeys(t)
	require.False(t, p.b.nextX509CA.IsEmpty())

	entries := p.journalEntries(t)
	require.Equal(t, 1, countStatus(entries.X509CAs, journal.Status_PREPARED))
	require.Equal(t, 1, countStatus(entries.JwtKeys, journal.Status_PREPARED))
	require.Equal(t, 1, countStatus(entries.WitKeys, journal.Status_PREPARED))
}

func TestPoolModeRotateFollowsActivationByAnotherInstance(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	require.NoError(t, p.a.PrepareX509CA(ctx))
	require.NoError(t, p.a.PrepareJWTKey(ctx))
	require.NoError(t, p.a.PrepareWITKey(ctx))
	require.NoError(t, p.b.SyncFromJournal(ctx))

	require.NoError(t, p.a.RotateX509CA(ctx))
	p.a.RotateJWTKey(ctx)
	p.a.RotateWITKey(ctx)

	// B has not synced the activation, so it also rotates.
	require.NoError(t, p.b.RotateX509CA(ctx))
	p.b.RotateJWTKey(ctx)
	p.b.RotateWITKey(ctx)
	p.requireSameKeys(t)

	entries := p.journalEntries(t)
	require.Equal(t, 1, countStatus(entries.X509CAs, journal.Status_ACTIVE))
	require.Equal(t, 1, countStatus(entries.JwtKeys, journal.Status_ACTIVE))
	require.Equal(t, 1, countStatus(entries.WitKeys, journal.Status_ACTIVE))
}

func TestPoolModePrepareDoesNotReplaceActiveKeys(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	// A prepares and activates new keys before B syncs, so B still believes
	// that the slot that is now active is its empty next slot.
	require.NoError(t, p.a.PrepareX509CA(ctx))
	require.NoError(t, p.a.PrepareJWTKey(ctx))
	require.NoError(t, p.a.PrepareWITKey(ctx))
	require.NoError(t, p.a.RotateX509CA(ctx))
	p.a.RotateJWTKey(ctx)
	p.a.RotateWITKey(ctx)

	require.ErrorContains(t, p.b.PrepareX509CA(ctx), "holds the active X509 CA in the shared journal")
	require.ErrorContains(t, p.b.PrepareJWTKey(ctx), "holds the active JWT key in the shared journal")
	require.ErrorContains(t, p.b.PrepareWITKey(ctx), "holds the active WIT key in the shared journal")

	// Once B syncs it is back in step, and the active keys are untouched.
	require.NoError(t, p.b.SyncFromJournal(ctx))
	p.requireSameKeys(t)
}

func TestPoolModeLocalStateUnchangedWhenJournalUpdateFails(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	require.NoError(t, p.a.PrepareX509CA(ctx))
	require.NoError(t, p.a.PrepareJWTKey(ctx))
	require.NoError(t, p.a.PrepareWITKey(ctx))
	require.NoError(t, p.b.SyncFromJournal(ctx))

	x509CA, jwtKey, witKey := p.caA.X509CA(), p.caA.JWTKey(), p.caA.WITKey()
	currentX509CA, currentJWTKey, currentWITKey := p.a.currentX509CA, p.a.currentJWTKey, p.a.currentWITKey

	p.cat.SetDataStore(failingJournalTx{DataStore: p.ds})
	require.NoError(t, p.a.RotateX509CA(ctx)) // failure is only logged
	p.a.RotateJWTKey(ctx)
	p.a.RotateWITKey(ctx)
	p.cat.SetDataStore(p.ds)

	require.Same(t, currentX509CA, p.a.currentX509CA)
	require.Same(t, currentJWTKey, p.a.currentJWTKey)
	require.Same(t, currentWITKey, p.a.currentWITKey)
	require.Same(t, x509CA, p.caA.X509CA())
	require.Same(t, jwtKey, p.caA.JWTKey())
	require.Same(t, witKey, p.caA.WITKey())
	p.requireSameKeys(t)

	// The rotation succeeds once the datastore is back.
	require.NoError(t, p.a.RotateX509CA(ctx))
	p.a.RotateJWTKey(ctx)
	p.a.RotateWITKey(ctx)
	require.NoError(t, p.b.SyncFromJournal(ctx))
	p.requireSameKeys(t)
	require.NotSame(t, x509CA, p.caA.X509CA())
}

// failingJournalTx fails to save the changes that are made to shared
// journals.
type failingJournalTx struct {
	datastore.DataStore
}

func (ds failingJournalTx) SetNamedCAJournal(context.Context, string, *datastore.CAJournal, []byte) error {
	return context.DeadlineExceeded
}

// setKeyClaims replaces the claims in the shared journal with one claim per
// kind of key, for the slots that the instances prepare next.
func (p *poolTest) setKeyClaims(t *testing.T, owner string) {
	err := updateSharedCAJournal(context.Background(), p.ds, "key-pool-1", func(caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
		entries := new(journal.Entries)
		if err := proto.Unmarshal(caJournal.Data, entries); err != nil {
			return nil, err
		}

		expiresAt := p.clock.Now().Add(keyClaimTTL).Unix()
		entries.Claims = []*journal.KeyClaim{
			{Kind: keyKindX509CA, SlotId: p.a.nextX509CA.id, Owner: owner, ExpiresAt: expiresAt},
			{Kind: keyKindJWTKey, SlotId: p.a.nextJWTKey.id, Owner: owner, ExpiresAt: expiresAt},
			{Kind: keyKindWITKey, SlotId: p.a.nextWITKey.id, Owner: owner, ExpiresAt: expiresAt},
		}

		var err error
		caJournal.Data, err = proto.Marshal(entries)
		return caJournal, err
	})
	require.NoError(t, err)
}

// stealKeyClaims hands the claims that are in the shared journal to the
// given owner.
func (p *poolTest) stealKeyClaims(t *testing.T, owner string) {
	err := updateSharedCAJournal(context.Background(), p.ds, "key-pool-1", func(caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
		entries := new(journal.Entries)
		if err := proto.Unmarshal(caJournal.Data, entries); err != nil {
			return nil, err
		}
		for _, claim := range entries.Claims {
			claim.Owner = owner
		}

		var err error
		caJournal.Data, err = proto.Marshal(entries)
		return caJournal, err
	})
	require.NoError(t, err)
}

func prepareKeys(ctx context.Context, m *Manager) error {
	return errors.Join(m.PrepareX509CA(ctx), m.PrepareJWTKey(ctx), m.PrepareWITKey(ctx))
}

func TestPoolModePrepareWaitsForKeysClaimedByAnotherInstance(t *testing.T) {
	p := setupPoolTest(t)

	// B is preparing the keys.
	p.setKeyClaims(t, p.b.instanceID)

	// A does not generate them while B holds the claims.
	ctx, cancel := context.WithTimeout(context.Background(), 2*keyClaimPollInterval)
	defer cancel()
	for _, prepare := range []func(context.Context) error{p.a.PrepareX509CA, p.a.PrepareJWTKey, p.a.PrepareWITKey} {
		// A waits for as long as it is given.
		require.ErrorContains(t, prepare(ctx), context.DeadlineExceeded.Error())
	}
	require.True(t, p.a.nextX509CA.IsEmpty())
	require.True(t, p.a.nextJWTKey.IsEmpty())
	require.True(t, p.a.nextWITKey.IsEmpty())
	for _, keyID := range []string{p.a.nextX509CA.KmKeyID(), p.a.nextJWTKey.KmKeyID(), p.a.nextWITKey.KmKeyID()} {
		_, err := p.km.GetKey(context.Background(), keyID)
		require.Error(t, err, "key %q was generated", keyID)
	}
	require.Len(t, p.journalEntries(t).Claims, 3)

	// A loads the keys once B is done with them.
	done := make(chan error, 1)
	go func() {
		done <- prepareKeys(context.Background(), p.a)
	}()
	select {
	case err := <-done:
		require.FailNow(t, "instance A did not wait for the claimed keys", "error: %v", err)
	case <-time.After(keyClaimPollInterval / 2):
	}

	require.NoError(t, prepareKeys(context.Background(), p.b))
	require.NoError(t, <-done)

	require.False(t, p.a.nextX509CA.IsEmpty())
	p.requireSameKeys(t)

	entries := p.journalEntries(t)
	require.Empty(t, entries.Claims)
	require.Equal(t, 1, countStatus(entries.X509CAs, journal.Status_PREPARED))
	require.Equal(t, 1, countStatus(entries.JwtKeys, journal.Status_PREPARED))
	require.Equal(t, 1, countStatus(entries.WitKeys, journal.Status_PREPARED))
}

func TestPoolModePrepareTakesOverExpiredClaims(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	// An instance claimed the keys and never finished preparing them.
	p.setKeyClaims(t, "gone")
	p.clock.Add(keyClaimTTL)

	require.NoError(t, prepareKeys(ctx, p.a))
	require.NoError(t, p.b.SyncFromJournal(ctx))

	require.False(t, p.a.nextX509CA.IsEmpty())
	p.requireSameKeys(t)

	entries := p.journalEntries(t)
	require.Empty(t, entries.Claims)
	require.Equal(t, 1, countStatus(entries.X509CAs, journal.Status_PREPARED))
	require.Equal(t, 1, countStatus(entries.JwtKeys, journal.Status_PREPARED))
	require.Equal(t, 1, countStatus(entries.WitKeys, journal.Status_PREPARED))
}

func TestPoolModePrepareDiscardsKeysWhenClaimIsLost(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	// Another instance takes over the claims while A generates the keys, as
	// it would if A took longer than the claims last.
	p.cat.SetKeyManager(generateKeyHook{
		KeyManager: p.km,
		hook:       func() { p.stealKeyClaims(t, "other") },
	})

	for _, prepare := range []func(context.Context) error{p.a.PrepareX509CA, p.a.PrepareJWTKey, p.a.PrepareWITKey} {
		require.ErrorContains(t, prepare(ctx), "was lost to another instance")
	}

	// The keys that A generated are not used.
	require.True(t, p.a.nextX509CA.IsEmpty())
	require.True(t, p.a.nextJWTKey.IsEmpty())
	require.True(t, p.a.nextWITKey.IsEmpty())

	entries := p.journalEntries(t)
	require.Len(t, entries.Claims, 3)
	for _, claim := range entries.Claims {
		require.Equal(t, "other", claim.Owner)
	}
	require.Zero(t, countStatus(entries.X509CAs, journal.Status_PREPARED))
	require.Zero(t, countStatus(entries.JwtKeys, journal.Status_PREPARED))
	require.Zero(t, countStatus(entries.WitKeys, journal.Status_PREPARED))

	require.NoError(t, p.b.SyncFromJournal(ctx))
	p.requireSameKeys(t)
}

func TestPoolModeClaimIsReleasedWhenKeyGenerationFails(t *testing.T) {
	ctx := context.Background()
	p := setupPoolTest(t)

	p.cat.SetKeyManager(generateKeyHook{KeyManager: p.km, err: errors.New("ohno")})
	for _, prepare := range []func(context.Context) error{p.a.PrepareX509CA, p.a.PrepareJWTKey, p.a.PrepareWITKey} {
		require.ErrorContains(t, prepare(ctx), "ohno")
	}
	require.Empty(t, p.journalEntries(t).Claims)

	// Another instance can prepare the keys right away.
	p.cat.SetKeyManager(p.km)
	require.NoError(t, prepareKeys(ctx, p.b))
	require.NoError(t, p.a.SyncFromJournal(ctx))
	require.False(t, p.a.nextX509CA.IsEmpty())
	p.requireSameKeys(t)
}

// generateKeyHook is a KeyManager that calls hook, or fails with err, when a
// key is generated.
type generateKeyHook struct {
	keymanager.KeyManager
	hook func()
	err  error
}

func (km generateKeyHook) GenerateKey(ctx context.Context, id string, keyType keymanager.KeyType) (keymanager.Key, error) {
	if km.err != nil {
		return nil, km.err
	}
	key, err := km.KeyManager.GenerateKey(ctx, id, keyType)
	if err == nil && km.hook != nil {
		km.hook()
	}
	return key, err
}
