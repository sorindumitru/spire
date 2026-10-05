package manager

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"
	"time"

	"github.com/andres-erbsen/clock"
	"github.com/gofrs/uuid/v5"
	"github.com/sirupsen/logrus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/common/backoff"
	"github.com/spiffe/spire/pkg/common/coretypes/x509certificate"
	"github.com/spiffe/spire/pkg/common/telemetry"
	telemetry_server "github.com/spiffe/spire/pkg/common/telemetry/server"
	"github.com/spiffe/spire/pkg/common/x509util"
	"github.com/spiffe/spire/pkg/server/ca"
	"github.com/spiffe/spire/pkg/server/catalog"
	"github.com/spiffe/spire/pkg/server/credtemplate"
	"github.com/spiffe/spire/pkg/server/credvalidator"
	"github.com/spiffe/spire/pkg/server/datastore"
	"github.com/spiffe/spire/pkg/server/plugin/keymanager"
	"github.com/spiffe/spire/pkg/server/plugin/notifier"
	"github.com/spiffe/spire/proto/private/server/journal"
	"github.com/spiffe/spire/proto/spire/common"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	publishJWKTimeout         = 5 * time.Second
	safetyThresholdBundle     = 24 * time.Hour
	safetyThresholdCAJournals = time.Hour * 24 * 14 // Two weeks

	thirtyDays                  = 30 * 24 * time.Hour
	preparationThresholdCap     = thirtyDays
	preparationThresholdDivisor = 2

	subscribeBundleBackoffInterval = 5 * time.Second

	taintBackoffInterval       = 5 * time.Second
	taintBackoffMaxElapsedTime = 1 * time.Minute
)

type ManagedCA interface {
	SetX509CA(*ca.X509CA)
	SetJWTKey(*ca.JWTKey)
	SetWITKey(*ca.WITKey)
	NotifyTaintedX509Authorities([]*x509.Certificate)
}

type AuthorityManager interface {
	GetCurrentJWTKeySlot() Slot
	GetNextJWTKeySlot() Slot
	PrepareJWTKey(ctx context.Context) error
	RotateJWTKey(ctx context.Context)
	GetCurrentX509CASlot() Slot
	GetNextX509CASlot() Slot
	PrepareX509CA(ctx context.Context) error
	RotateX509CA(ctx context.Context) error
	GetCurrentWITKeySlot() Slot
	GetNextWITKeySlot() Slot
	PrepareWITKey(ctx context.Context) error
	RotateWITKey(ctx context.Context)
	IsUpstreamAuthority() bool
	IsJWTSVIDsDisabled() bool
	IsWITSVIDsDisabled() bool
	PublishJWTKey(ctx context.Context, jwtKey *common.PublicKey) ([]*common.PublicKey, error)
	PublishWITKey(ctx context.Context, witKey *common.PublicKey) ([]*common.PublicKey, error)
	NotifyTaintedX509Authority(ctx context.Context, authorityID string) error
	SubscribeToLocalBundle(ctx context.Context) error
}

type Config struct {
	CredBuilder     *credtemplate.Builder
	CredValidator   *credvalidator.Validator
	CA              ManagedCA
	Catalog         catalog.Catalog
	TrustDomain     spiffeid.TrustDomain
	X509CAKeyType   keymanager.KeyType
	DisableJWTSVIDs bool
	DisableWITSVIDs bool
	JWTKeyType      keymanager.KeyType
	WITKeyType      keymanager.KeyType
	Dir             string
	Log             logrus.FieldLogger
	Metrics         telemetry.Metrics
	Clock           clock.Clock
	CAKeySlots      int
	// CAKeySlotsPrefix is an optional label included in the KeyManager key
	// IDs when CAKeySlots > 0.
	CAKeySlotsPrefix string
}

type Manager struct {
	c                            Config
	caTTL                        time.Duration
	bundleUpdatedCh              chan struct{}
	taintedUpstreamAuthoritiesCh chan []*x509.Certificate
	upstreamClient               *ca.UpstreamClient
	upstreamPluginName           string

	currentX509CA *x509CASlot
	nextX509CA    *x509CASlot
	x509CAMutex   sync.RWMutex

	currentJWTKey *jwtKeySlot
	nextJWTKey    *jwtKeySlot
	jwtKeyMutex   sync.RWMutex

	currentWITKey *witKeySlot
	nextWITKey    *witKeySlot
	witKeyMutex   sync.RWMutex

	journal *Journal

	// pool is the shared key pool slot this instance was assigned to. Only
	// set when CAKeySlots > 0.
	pool keyPool

	// instanceID identifies this instance in the claims it makes in the
	// journal it shares with the other instances of the key pool slot.
	instanceID string

	// slotLoader loads slots from journal entries written by other
	// instances sharing the key pool slot.
	slotLoader *SlotLoader

	// Used to log a warning only once when the UpstreamAuthority does not support JWT-SVIDs.
	jwtUnimplementedWarnOnce sync.Once

	// Used to log a warning only once when the UpstreamAuthority does not support WIT-SVIDs.
	witUnimplementedWarnOnce sync.Once

	// Used for testing backoff, must not be set in regular code
	triggerBackOffCh chan error
}

func NewManager(ctx context.Context, c Config) (*Manager, error) {
	if c.Clock == nil {
		c.Clock = clock.New()
	}

	m := &Manager{
		c:                            c,
		caTTL:                        c.CredBuilder.Config().X509CATTL,
		bundleUpdatedCh:              make(chan struct{}, 1),
		taintedUpstreamAuthoritiesCh: make(chan []*x509.Certificate, 1),
	}

	if upstreamAuthority, ok := c.Catalog.GetUpstreamAuthority(); ok {
		m.upstreamClient = ca.NewUpstreamClient(ca.UpstreamClientConfig{
			UpstreamAuthority: upstreamAuthority,
			BundleUpdater: &bundleUpdater{
				log:                         c.Log,
				trustDomainID:               c.TrustDomain.IDString(),
				ds:                          c.Catalog.GetDataStore(),
				updated:                     m.bundleUpdated,
				upstreamAuthoritiesTainted:  m.notifyUpstreamAuthoritiesTainted,
				processedTaintedAuthorities: map[string]struct{}{},
			},
		})
		m.upstreamPluginName = upstreamAuthority.Name()
	}

	if c.CAKeySlots > 0 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(c.CAKeySlots)))
		if err != nil {
			return nil, fmt.Errorf("failed to pick pool slot: %w", err)
		}
		m.pool = keyPool{prefix: c.CAKeySlotsPrefix, slot: int(n.Int64()) + 1}

		instanceID, err := uuid.NewV4()
		if err != nil {
			return nil, fmt.Errorf("failed to generate instance ID: %w", err)
		}
		m.instanceID = instanceID.String()
		c.Log.WithField("pool_slot", m.pool.slot).Info("Assigned to shared key pool slot")
	}

	loader := &SlotLoader{
		TrustDomain:    c.TrustDomain,
		Log:            c.Log,
		Dir:            c.Dir,
		Catalog:        c.Catalog,
		UpstreamClient: m.upstreamClient,
		Pool:           m.pool,
	}

	m.slotLoader = loader

	journal, slots, err := loader.load(ctx)
	if err != nil {
		return nil, err
	}

	now := m.c.Clock.Now()
	m.journal = journal
	if currentX509CA, ok := slots[CurrentX509CASlot]; ok {
		m.currentX509CA = currentX509CA.(*x509CASlot)

		if !currentX509CA.IsEmpty() && !currentX509CA.ShouldActivateNext(now) {
			// activate the X509 CA immediately if it is set and not within
			// activation time of the next X509 CA.
			m.activateX509CA(ctx)
		}
	}

	if nextX509CA, ok := slots[NextX509CASlot]; ok {
		m.nextX509CA = nextX509CA.(*x509CASlot)
	}

	if currentJWTKey, ok := slots[CurrentJWTKeySlot]; ok {
		m.currentJWTKey = currentJWTKey.(*jwtKeySlot)

		// TODO: Activation on journal depends on dates, it will need to be
		// refactored to allow to set a status, because when forcing a rotation,
		// we are no longer able to depend on a date.
		if !currentJWTKey.IsEmpty() && !currentJWTKey.ShouldActivateNext(now) {
			// activate the JWT key immediately if it is set and not within
			// activation time of the next JWT key.
			m.activateJWTKey(ctx)
		}
	}

	if nextJWTKey, ok := slots[NextJWTKeySlot]; ok {
		m.nextJWTKey = nextJWTKey.(*jwtKeySlot)
	}

	if currentWITKey, ok := slots[CurrentWITKeySlot]; ok {
		m.currentWITKey = currentWITKey.(*witKeySlot)

		if !currentWITKey.IsEmpty() && !currentWITKey.ShouldActivateNext(now) {
			// activate the WIT key immediately if it is set and not within
			// activation time of the next WIT key.
			m.activateWITKey(ctx)
		}
	}

	if nextWITKey, ok := slots[NextWITKeySlot]; ok {
		m.nextWITKey = nextWITKey.(*witKeySlot)
	}

	if m.nextX509CA != nil && !m.nextX509CA.IsEmpty() {
		m.setX509CARotateMaxTTLGauge(m.c.Clock.Now())
	}

	return m, nil
}

func (m *Manager) IsPoolMode() bool {
	return m.c.CAKeySlots > 0
}

func (m *Manager) PoolSlotNum() int {
	return m.pool.slot
}

// SyncFromJournal re-reads the journal from the datastore and updates
// local state if another instance has prepared or activated keys.
func (m *Manager) SyncFromJournal(ctx context.Context) error {
	if !m.IsPoolMode() {
		return nil
	}

	// The journal is read before taking the key mutexes, so that a slow
	// datastore does not hold up the lookups of the local keys.
	generation := m.journal.getGeneration()

	caJournal, err := m.c.Catalog.GetDataStore().FetchNamedCAJournal(ctx, m.pool.journalID())
	if err != nil {
		return fmt.Errorf("failed to fetch CA journal: %w", err)
	}

	m.x509CAMutex.Lock()
	defer m.x509CAMutex.Unlock()
	m.jwtKeyMutex.Lock()
	defer m.jwtKeyMutex.Unlock()
	m.witKeyMutex.Lock()
	defer m.witKeyMutex.Unlock()

	if m.journal.getGeneration() != generation {
		// This instance prepared or activated a key in the meantime, so what
		// was read may be older than the local state. Leave it for the next
		// sync.
		return nil
	}

	entries := new(journal.Entries)
	if err := proto.Unmarshal(caJournal.Data, entries); err != nil {
		return fmt.Errorf("failed to unmarshal journal entries: %w", err)
	}

	x509Err := m.syncX509CAFromEntries(ctx, entries)
	if !m.IsJWTSVIDsDisabled() {
		m.syncJWTKeyFromEntries(ctx, entries)
	}
	if !m.IsWITSVIDsDisabled() {
		m.syncWITKeyFromEntries(ctx, entries)
	}

	m.journal.setEntries(entries)
	if caJournal.ActiveX509AuthorityID != "" {
		m.journal.setActiveX509AuthorityID(caJournal.ActiveX509AuthorityID)
	}

	return x509Err
}

// syncX509CAFromEntries adopts the X509 CAs that other instances activated or
// prepared. Entries are loaded into the slot they were written for, since the
// slot ID determines the KeyManager key that backs them.
func (m *Manager) syncX509CAFromEntries(ctx context.Context, entries *journal.Entries) error {
	var active, prepared *journal.X509CAEntry
	for _, entry := range entries.X509CAs {
		switch entry.Status {
		case journal.Status_ACTIVE:
			active = entry
		case journal.Status_PREPARED:
			prepared = entry
		default:
		}
	}

	if active != nil && (m.currentX509CA.IsEmpty() || active.AuthorityId != m.currentX509CA.AuthorityID()) {
		slot, badReason, err := m.slotLoader.loadX509CASlotFromEntry(ctx, active)
		switch {
		case err != nil:
			return fmt.Errorf("failed to load activated X509 CA: %w", err)
		case slot == nil:
			return fmt.Errorf("failed to load activated X509 CA: %s", badReason)
		}

		m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             slot.id,
			telemetry.LocalAuthorityID: slot.authorityID,
		}).Info("Detected X509 CA activation by another instance, syncing")

		// Slots are updated in place: callers such as the rotator hold on to
		// them across calls.
		if m.nextX509CA.id == slot.id {
			// The slot that is next locally was activated: swap the slots,
			// as a local rotation does.
			m.currentX509CA, m.nextX509CA = m.nextX509CA, m.currentX509CA
		}
		m.nextX509CA.Reset()
		*m.currentX509CA = *slot
		m.c.CA.SetX509CA(m.currentX509CA.x509CA)
	}

	if prepared != nil && (m.nextX509CA.IsEmpty() || prepared.AuthorityId != m.nextX509CA.AuthorityID()) {
		log := m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             prepared.SlotId,
			telemetry.LocalAuthorityID: prepared.AuthorityId,
		})
		switch {
		case prepared.SlotId == m.nextX509CA.id:
			slot, badReason, err := m.slotLoader.loadX509CASlotFromEntry(ctx, prepared)
			switch {
			case err != nil:
				log.WithError(err).Warn("Failed to load prepared X509 CA from another instance")
			case slot == nil:
				log.WithField(telemetry.Reason, badReason).Warn("Failed to load prepared X509 CA from another instance")
			default:
				log.Info("Detected X509 CA preparation by another instance, loading")
				*m.nextX509CA = *slot
			}
		case !m.currentX509CA.IsEmpty():
			log.Warn("Prepared X509 CA in the shared journal is not in the local next slot; ignoring")
		default:
		}
	}

	return nil
}

func (m *Manager) syncJWTKeyFromEntries(ctx context.Context, entries *journal.Entries) {
	var active, prepared *journal.JWTKeyEntry
	for _, entry := range entries.JwtKeys {
		switch entry.Status {
		case journal.Status_ACTIVE:
			active = entry
		case journal.Status_PREPARED:
			prepared = entry
		default:
		}
	}

	if active != nil && (m.currentJWTKey.IsEmpty() || active.AuthorityId != m.currentJWTKey.AuthorityID()) {
		log := m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             active.SlotId,
			telemetry.LocalAuthorityID: active.AuthorityId,
		})
		slot, badReason, err := m.slotLoader.loadJWTKeySlotFromEntry(ctx, active)
		switch {
		case err != nil:
			log.WithError(err).Warn("Failed to load activated JWT key from another instance")
		case slot == nil:
			log.WithField(telemetry.Reason, badReason).Warn("Failed to load activated JWT key from another instance")
		default:
			log.Info("Detected JWT key activation by another instance, syncing")
			// Slots are updated in place: callers such as the rotator hold on to
			// them across calls.
			if m.nextJWTKey.id == slot.id {
				// The slot that is next locally was activated: swap the slots,
				// as a local rotation does.
				m.currentJWTKey, m.nextJWTKey = m.nextJWTKey, m.currentJWTKey
			}
			m.nextJWTKey.Reset()
			*m.currentJWTKey = *slot
			m.c.CA.SetJWTKey(m.currentJWTKey.jwtKey)
		}
	}

	if prepared != nil && (m.nextJWTKey.IsEmpty() || prepared.AuthorityId != m.nextJWTKey.AuthorityID()) {
		log := m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             prepared.SlotId,
			telemetry.LocalAuthorityID: prepared.AuthorityId,
		})
		switch {
		case prepared.SlotId == m.nextJWTKey.id:
			slot, badReason, err := m.slotLoader.loadJWTKeySlotFromEntry(ctx, prepared)
			switch {
			case err != nil:
				log.WithError(err).Warn("Failed to load prepared JWT key from another instance")
			case slot == nil:
				log.WithField(telemetry.Reason, badReason).Warn("Failed to load prepared JWT key from another instance")
			default:
				log.Info("Detected JWT key preparation by another instance, loading")
				*m.nextJWTKey = *slot
			}
		case !m.currentJWTKey.IsEmpty():
			log.Warn("Prepared JWT key in the shared journal is not in the local next slot; ignoring")
		default:
		}
	}
}

func (m *Manager) syncWITKeyFromEntries(ctx context.Context, entries *journal.Entries) {
	var active, prepared *journal.WITKeyEntry
	for _, entry := range entries.WitKeys {
		switch entry.Status {
		case journal.Status_ACTIVE:
			active = entry
		case journal.Status_PREPARED:
			prepared = entry
		default:
		}
	}

	if active != nil && (m.currentWITKey.IsEmpty() || active.AuthorityId != m.currentWITKey.AuthorityID()) {
		log := m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             active.SlotId,
			telemetry.LocalAuthorityID: active.AuthorityId,
		})
		slot, badReason, err := m.slotLoader.loadWITKeySlotFromEntry(ctx, active)
		switch {
		case err != nil:
			log.WithError(err).Warn("Failed to load activated WIT key from another instance")
		case slot == nil:
			log.WithField(telemetry.Reason, badReason).Warn("Failed to load activated WIT key from another instance")
		default:
			log.Info("Detected WIT key activation by another instance, syncing")
			// Slots are updated in place: callers such as the rotator hold on to
			// them across calls.
			if m.nextWITKey.id == slot.id {
				// The slot that is next locally was activated: swap the slots,
				// as a local rotation does.
				m.currentWITKey, m.nextWITKey = m.nextWITKey, m.currentWITKey
			}
			m.nextWITKey.Reset()
			*m.currentWITKey = *slot
			m.c.CA.SetWITKey(m.currentWITKey.witKey)
		}
	}

	if prepared != nil && (m.nextWITKey.IsEmpty() || prepared.AuthorityId != m.nextWITKey.AuthorityID()) {
		log := m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             prepared.SlotId,
			telemetry.LocalAuthorityID: prepared.AuthorityId,
		})
		switch {
		case prepared.SlotId == m.nextWITKey.id:
			slot, badReason, err := m.slotLoader.loadWITKeySlotFromEntry(ctx, prepared)
			switch {
			case err != nil:
				log.WithError(err).Warn("Failed to load prepared WIT key from another instance")
			case slot == nil:
				log.WithField(telemetry.Reason, badReason).Warn("Failed to load prepared WIT key from another instance")
			default:
				log.Info("Detected WIT key preparation by another instance, loading")
				*m.nextWITKey = *slot
			}
		case !m.currentWITKey.IsEmpty():
			log.Warn("Prepared WIT key in the shared journal is not in the local next slot; ignoring")
		default:
		}
	}
}

func (m *Manager) Close() {
	if m.upstreamClient != nil {
		_ = m.upstreamClient.Close()
	}
}

func (m *Manager) NotifyTaintedX509Authority(ctx context.Context, authorityID string) error {
	taintedAuthority, err := m.fetchRootCAByAuthorityID(ctx, authorityID)
	if err != nil {
		return err
	}

	m.c.CA.NotifyTaintedX509Authorities([]*x509.Certificate{taintedAuthority})
	return nil
}

func (m *Manager) IsJWTSVIDsDisabled() bool {
	return m.c.DisableJWTSVIDs
}

func (m *Manager) IsWITSVIDsDisabled() bool {
	return m.c.DisableWITSVIDs
}

func (m *Manager) GetCurrentX509CASlot() Slot {
	m.x509CAMutex.RLock()
	defer m.x509CAMutex.RUnlock()

	return m.currentX509CA
}

func (m *Manager) GetNextX509CASlot() Slot {
	m.x509CAMutex.RLock()
	defer m.x509CAMutex.RUnlock()

	return m.nextX509CA
}

func (m *Manager) PrepareX509CA(ctx context.Context) (err error) {
	counter := telemetry_server.StartServerCAManagerPrepareX509CACall(m.c.Metrics)
	defer counter.Done(&err)

	m.x509CAMutex.Lock()
	defer m.x509CAMutex.Unlock()

	if m.IsPoolMode() {
		return m.prepareX509CAPoolMode(ctx)
	}

	return m.prepareX509CALocal(ctx)
}

func (m *Manager) prepareX509CALocal(ctx context.Context) error {
	// If current is not empty, prepare the next.
	// If the journal has been started, we will be preparing on next.
	// This is only needed when the journal has not been started.
	slot := m.currentX509CA
	if !slot.IsEmpty() {
		slot = m.nextX509CA
	}

	log := m.c.Log.WithField(telemetry.Slot, slot.id)
	log.Debug("Preparing X509 CA")

	slot.Reset()

	now := m.c.Clock.Now()
	km := m.c.Catalog.GetKeyManager()
	signer, err := km.GenerateKey(ctx, slot.KmKeyID(), m.c.X509CAKeyType)
	if err != nil {
		return err
	}

	var x509CA *ca.X509CA
	if m.upstreamClient != nil {
		x509CA, err = m.upstreamSignX509CA(ctx, signer)
		if err != nil {
			return err
		}
	} else {
		x509CA, err = m.selfSignX509CA(ctx, signer)
		if err != nil {
			return err
		}
	}

	slot.issuedAt = now
	slot.x509CA = x509CA
	slot.status = journal.Status_PREPARED
	slot.authorityID = x509util.SubjectKeyIDToString(x509CA.Certificate.SubjectKeyId)
	slot.upstreamAuthorityID = x509util.SubjectKeyIDToString(x509CA.Certificate.AuthorityKeyId)
	slot.publicKey = slot.x509CA.Certificate.PublicKey
	slot.notAfter = slot.x509CA.NotAfter

	// Compare against request time, rather than NotBefore (which may be
	// backdated), and allow for upstream clock skew plus certificate timestamp
	// truncation to seconds.
	if m.upstreamClient != nil && slot.notAfter.Add(credtemplate.NotBeforeCushion+time.Second).Before(now.Add(m.caTTL)) {
		log.WithFields(logrus.Fields{
			telemetry.Alert:           true,
			telemetry.AlertType:       telemetry.ShortenedLifetimeAlertType,
			telemetry.RequestedTTL:    m.caTTL.Seconds(),
			telemetry.EffectiveTTL:    slot.notAfter.Sub(now).Seconds(),
			telemetry.ChainExpiration: slot.notAfter,
			telemetry.PluginName:      m.upstreamPluginName,
		}).Warn("Upstream authority issued an X509 CA with a shorter usable lifetime than requested")
	}

	if slot.notAfter.Before(slot.x509CA.Certificate.NotAfter) {
		log.WithFields(logrus.Fields{
			telemetry.Alert:                 true,
			telemetry.AlertType:             telemetry.ShortenedLifetimeAlertType,
			telemetry.CertificateExpiration: slot.x509CA.Certificate.NotAfter,
			telemetry.ChainExpiration:       slot.notAfter,
		}).Warn("Upstream authority issued an X509 CA that outlives its certificate chain; rotation will use the chain expiration")
	}
	if slot == m.nextX509CA && !slot.notAfter.After(m.currentX509CA.notAfter) {
		log.WithFields(logrus.Fields{
			telemetry.Alert:                   true,
			telemetry.AlertType:               telemetry.ShortenedLifetimeAlertType,
			telemetry.CurrentChainExpiration:  m.currentX509CA.notAfter,
			telemetry.PreparedChainExpiration: slot.notAfter,
		}).Warn("Prepared X509 CA does not extend the current X509 CA lifetime")
	}
	m.setX509CARotateMaxTTLGauge(now)

	if err := m.journal.AppendX509CA(ctx, slot.id, slot.issuedAt, slot.x509CA); err != nil {
		log.WithError(err).Error("Unable to append X509 CA to journal")
	}

	m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:                slot.id,
		telemetry.IssuedAt:            slot.issuedAt,
		telemetry.Expiration:          slot.notAfter,
		telemetry.SelfSigned:          m.upstreamClient == nil,
		telemetry.LocalAuthorityID:    slot.authorityID,
		telemetry.UpstreamAuthorityID: slot.upstreamAuthorityID,
	}).Info("X509 CA prepared")
	return nil
}

// prepareX509CAPoolMode prepares the X509 CA while holding the lock on the
// shared journal row. The row lock is the only mutual exclusion between the
// instances sharing the pool slot, so the key is generated and signed under
// it: otherwise two instances could generate the same KeyManager key at the
// same time. Local state is only updated once the journal is committed.
func (m *Manager) prepareX509CAPoolMode(ctx context.Context) error {
	target := m.currentX509CA
	if !target.IsEmpty() {
		target = m.nextX509CA
	}
	slotID := target.id

	log := m.c.Log.WithField(telemetry.Slot, slotID)
	log.Debug("Preparing X509 CA (pool mode)")

	km := m.c.Catalog.GetKeyManager()

	var prepared *x509CASlot
	newEntries, err := m.claimKeyPreparation(ctx, keyKindX509CA, slotID, func(entries *journal.Entries) (bool, bool, error) {
		prepared = nil
		now := m.c.Clock.Now()
		dirty := false
		for _, entry := range entries.X509CAs {
			if entry.SlotId != slotID {
				continue
			}
			switch entry.Status {
			case journal.Status_ACTIVE:
				if entry.NotAfter <= now.Unix() {
					continue
				}
				if target == m.currentX509CA {
					// This instance has no current X509 CA yet and another
					// one already activated it: load it instead.
					slot, badReason, err := m.slotLoader.loadX509CASlotFromEntry(ctx, entry)
					switch {
					case err != nil:
						return false, false, err
					case slot != nil:
						prepared = slot
						continue
					default:
						return false, false, fmt.Errorf("active X509 CA in slot %q of the shared journal is unusable: %s", slotID, badReason)
					}
				}
				// Generating the key would replace the key of the active
				// X509 CA.
				return false, false, fmt.Errorf("slot %q holds the active X509 CA in the shared journal; local state is out of date", slotID)
			case journal.Status_PREPARED:
				// Check if another instance already prepared the key
				slot, badReason, err := m.slotLoader.loadX509CASlotFromEntry(ctx, entry)
				switch {
				case err != nil:
					return false, false, err
				case slot != nil:
					prepared = slot
				default:
					log.WithField(telemetry.Reason, badReason).Warn("Discarding unusable prepared X509 CA from the shared journal")
					entry.Status = journal.Status_OLD
					dirty = true
				}
			default:
			}
		}
		return prepared != nil, dirty, nil
	})
	if err != nil {
		return err
	}
	if prepared != nil {
		log.Info("X509 CA already prepared or activated by another instance, loading key")
		// The slot is filled in place: callers such as the rotator hold on to
		// it across the call.
		*target = *prepared
		m.journal.setEntries(newEntries)
		return nil
	}

	// This instance holds the claim to prepare the key, so no other instance
	// generates it in the meantime.
	now := m.c.Clock.Now()
	slot := newX509CASlot(slotID, m.pool)
	x509CA, err := func() (*ca.X509CA, error) {
		generateCtx, cancel := context.WithTimeout(ctx, keyGenerationTimeout)
		defer cancel()
		signer, err := km.GenerateKey(generateCtx, slot.KmKeyID(), m.c.X509CAKeyType)
		if err != nil {
			return nil, err
		}

		if m.upstreamClient != nil {
			return m.upstreamSignX509CA(ctx, signer)
		}
		return m.selfSignX509CA(ctx, signer)
	}()
	if err != nil {
		m.releaseKeyClaim(ctx, keyKindX509CA, slotID)
		return err
	}

	slot.issuedAt = now
	slot.x509CA = x509CA
	slot.status = journal.Status_PREPARED
	slot.authorityID = x509util.SubjectKeyIDToString(x509CA.Certificate.SubjectKeyId)
	slot.upstreamAuthorityID = x509util.SubjectKeyIDToString(x509CA.Certificate.AuthorityKeyId)
	slot.publicKey = x509CA.Certificate.PublicKey
	slot.notAfter = x509CA.NotAfter

	newEntries, err = m.commitPreparedKey(ctx, keyKindX509CA, slotID, func(entries *journal.Entries) {
		entries.X509CAs = append(entries.X509CAs, &journal.X509CAEntry{
			SlotId:              slotID,
			IssuedAt:            now.Unix(),
			NotAfter:            x509CA.NotAfter.Unix(),
			NotAfterIsEffective: true,
			Certificate:         x509CA.Certificate.Raw,
			UpstreamChain:       chainDER(x509CA.UpstreamChain),
			Status:              journal.Status_PREPARED,
			AuthorityId:         slot.authorityID,
			UpstreamAuthorityId: slot.upstreamAuthorityID,
		})
		if exceeded := len(entries.X509CAs) - journalCap; exceeded > 0 {
			entries.X509CAs = slices.Clone(entries.X509CAs[exceeded:])
		}
	})
	if err != nil {
		return err
	}

	// The slot is filled in place: callers such as the rotator hold on to it
	// across the call.
	*target = *slot
	m.journal.setEntries(newEntries)

	m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:                target.id,
		telemetry.IssuedAt:            target.issuedAt,
		telemetry.Expiration:          target.x509CA.Certificate.NotAfter,
		telemetry.SelfSigned:          m.upstreamClient == nil,
		telemetry.LocalAuthorityID:    target.authorityID,
		telemetry.UpstreamAuthorityID: target.upstreamAuthorityID,
	}).Info("X509 CA prepared (pool mode)")
	return nil
}

func (m *Manager) IsUpstreamAuthority() bool {
	return m.upstreamClient != nil
}

func (m *Manager) ActivateX509CA(ctx context.Context) {
	m.x509CAMutex.RLock()
	defer m.x509CAMutex.RUnlock()

	m.activateX509CA(ctx)
}

func (m *Manager) RotateX509CA(ctx context.Context) error {
	m.x509CAMutex.Lock()
	defer m.x509CAMutex.Unlock()
	if !m.nextX509CA.NotAfter().After(m.c.Clock.Now()) {
		m.nextX509CA.Reset()
		return errors.New("prepared X509 CA has expired")
	}

	if m.IsPoolMode() {
		m.rotateX509CAPoolMode(ctx)
		return nil
	}

	m.currentX509CA, m.nextX509CA = m.nextX509CA, m.currentX509CA
	m.nextX509CA.Reset()
	if err := m.journal.UpdateX509CAStatus(ctx, m.nextX509CA.AuthorityID(), journal.Status_OLD); err != nil {
		m.c.Log.WithError(err).Error("Failed to update status on X509CA journal entry")
	}

	m.activateX509CA(ctx)
	return nil
}

func (m *Manager) rotateX509CAPoolMode(ctx context.Context) {
	nextAuthorityID := m.nextX509CA.AuthorityID()

	var (
		newEntries *journal.Entries
		activeID   string
		activated  bool
	)
	err := m.updateSharedJournal(ctx, func(caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
		newEntries, activeID, activated = nil, "", false

		entries := new(journal.Entries)
		if err := proto.Unmarshal(caJournal.Data, entries); err != nil {
			return nil, fmt.Errorf("failed to unmarshal journal entries: %w", err)
		}

		var nextEntry *journal.X509CAEntry
		for _, entry := range entries.X509CAs {
			if entry.AuthorityId == nextAuthorityID {
				nextEntry = entry
			}
		}

		switch {
		case nextEntry == nil:
			return nil, fmt.Errorf("prepared X509 CA %q is not in the shared journal", nextAuthorityID)
		case nextEntry.Status == journal.Status_ACTIVE:
			// Already activated by another instance: only local state needs
			// to catch up.
			m.c.Log.Info("X509 CA already activated by another instance")
			newEntries, activeID = entries, caJournal.ActiveX509AuthorityID
			return nil, nil
		case nextEntry.Status != journal.Status_PREPARED:
			return nil, fmt.Errorf("prepared X509 CA %q is no longer prepared in the shared journal", nextAuthorityID)
		}

		// We're first: do the rotation
		for _, entry := range entries.X509CAs {
			if entry.Status == journal.Status_ACTIVE {
				entry.Status = journal.Status_OLD
			}
		}
		nextEntry.Status = journal.Status_ACTIVE

		data, err := proto.Marshal(entries)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal journal entries: %w", err)
		}
		caJournal.Data = data
		caJournal.ActiveX509AuthorityID = activeAuthorityID(nextEntry)

		newEntries, activeID, activated = entries, caJournal.ActiveX509AuthorityID, true
		return caJournal, nil
	})
	if err != nil {
		m.c.Log.WithError(err).Error("Failed to rotate X509 CA in pool mode")
		return
	}

	// The journal is committed: update the local state.
	m.currentX509CA, m.nextX509CA = m.nextX509CA, m.currentX509CA
	m.nextX509CA.Reset()
	m.currentX509CA.status = journal.Status_ACTIVE

	m.journal.setEntries(newEntries)
	if activeID != "" {
		m.journal.setActiveX509AuthorityID(activeID)
	}
	m.c.CA.SetX509CA(m.currentX509CA.x509CA)

	if activated {
		m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:                m.currentX509CA.id,
			telemetry.IssuedAt:            m.currentX509CA.issuedAt,
			telemetry.Expiration:          m.currentX509CA.x509CA.Certificate.NotAfter,
			telemetry.LocalAuthorityID:    m.currentX509CA.authorityID,
			telemetry.UpstreamAuthorityID: m.currentX509CA.upstreamAuthorityID,
		}).Info("X509 CA activated (pool mode)")
	}
}

func (m *Manager) GetCurrentJWTKeySlot() Slot {
	m.jwtKeyMutex.RLock()
	defer m.jwtKeyMutex.RUnlock()

	return m.currentJWTKey
}

func (m *Manager) GetNextJWTKeySlot() Slot {
	m.jwtKeyMutex.RLock()
	defer m.jwtKeyMutex.RUnlock()

	return m.nextJWTKey
}

func (m *Manager) PrepareJWTKey(ctx context.Context) (err error) {
	if m.IsJWTSVIDsDisabled() {
		return nil
	}

	counter := telemetry_server.StartServerCAManagerPrepareJWTKeyCall(m.c.Metrics)
	defer counter.Done(&err)

	m.jwtKeyMutex.Lock()
	defer m.jwtKeyMutex.Unlock()

	if m.IsPoolMode() {
		return m.prepareJWTKeyPoolMode(ctx)
	}

	return m.prepareJWTKeyLocal(ctx)
}

func (m *Manager) prepareJWTKeyLocal(ctx context.Context) error {
	slot := m.currentJWTKey
	if !slot.IsEmpty() {
		slot = m.nextJWTKey
	}

	log := m.c.Log.WithField(telemetry.Slot, slot.id)
	log.Debug("Preparing JWT key")

	slot.Reset()

	now := m.c.Clock.Now()
	notAfter := now.Add(m.caTTL)

	km := m.c.Catalog.GetKeyManager()
	signer, err := km.GenerateKey(ctx, slot.KmKeyID(), m.c.JWTKeyType)
	if err != nil {
		return err
	}

	jwtKey, err := newJWTKey(signer, notAfter)
	if err != nil {
		return err
	}

	publicKey, err := publicKeyFromJWTKey(jwtKey)
	if err != nil {
		return err
	}

	if _, err := m.PublishJWTKey(ctx, publicKey); err != nil {
		return err
	}

	slot.issuedAt = now
	slot.jwtKey = jwtKey
	slot.status = journal.Status_PREPARED
	slot.authorityID = jwtKey.Kid
	slot.notAfter = jwtKey.NotAfter

	if err := m.journal.AppendJWTKey(ctx, slot.id, slot.issuedAt, slot.jwtKey); err != nil {
		log.WithError(err).Error("Unable to append JWT key to journal")
	}

	m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:             slot.id,
		telemetry.IssuedAt:         slot.issuedAt,
		telemetry.Expiration:       slot.jwtKey.NotAfter,
		telemetry.LocalAuthorityID: slot.authorityID,
	}).Info("JWT key prepared")
	return nil
}

// prepareJWTKeyPoolMode prepares the JWT key while holding the lock on the
// shared journal row. See prepareX509CAPoolMode.
func (m *Manager) prepareJWTKeyPoolMode(ctx context.Context) error {
	target := m.currentJWTKey
	if !target.IsEmpty() {
		target = m.nextJWTKey
	}
	slotID := target.id

	log := m.c.Log.WithField(telemetry.Slot, slotID)
	log.Debug("Preparing JWT key (pool mode)")

	km := m.c.Catalog.GetKeyManager()

	var prepared *jwtKeySlot
	newEntries, err := m.claimKeyPreparation(ctx, keyKindJWTKey, slotID, func(entries *journal.Entries) (bool, bool, error) {
		prepared = nil
		now := m.c.Clock.Now()
		dirty := false
		for _, entry := range entries.JwtKeys {
			if entry.SlotId != slotID {
				continue
			}
			switch entry.Status {
			case journal.Status_ACTIVE:
				if entry.NotAfter <= now.Unix() {
					continue
				}
				if target == m.currentJWTKey {
					// This instance has no current JWT key yet and another
					// one already activated it: load it instead.
					slot, badReason, err := m.slotLoader.loadJWTKeySlotFromEntry(ctx, entry)
					switch {
					case err != nil:
						return false, false, err
					case slot != nil:
						prepared = slot
						continue
					default:
						return false, false, fmt.Errorf("active JWT key in slot %q of the shared journal is unusable: %s", slotID, badReason)
					}
				}
				// Generating the key would replace the active JWT key.
				return false, false, fmt.Errorf("slot %q holds the active JWT key in the shared journal; local state is out of date", slotID)
			case journal.Status_PREPARED:
				// Check if another instance already prepared the key
				slot, badReason, err := m.slotLoader.loadJWTKeySlotFromEntry(ctx, entry)
				switch {
				case err != nil:
					return false, false, err
				case slot != nil:
					prepared = slot
				default:
					log.WithField(telemetry.Reason, badReason).Warn("Discarding unusable prepared JWT key from the shared journal")
					entry.Status = journal.Status_OLD
					dirty = true
				}
			default:
			}
		}
		return prepared != nil, dirty, nil
	})
	if err != nil {
		return err
	}
	if prepared != nil {
		log.Info("JWT key already prepared or activated by another instance, loading key")
		// The slot is filled in place: callers such as the rotator hold on to
		// it across the call.
		*target = *prepared
		m.journal.setEntries(newEntries)
		return nil
	}

	// This instance holds the claim to prepare the key, so no other instance
	// generates it in the meantime.
	now := m.c.Clock.Now()
	slot := newJWTKeySlot(slotID, m.pool)
	jwtKey, pkixBytes, err := func() (*ca.JWTKey, []byte, error) {
		generateCtx, cancel := context.WithTimeout(ctx, keyGenerationTimeout)
		defer cancel()
		signer, err := km.GenerateKey(generateCtx, slot.KmKeyID(), m.c.JWTKeyType)
		if err != nil {
			return nil, nil, err
		}

		jwtKey, err := newJWTKey(signer, now.Add(m.caTTL))
		if err != nil {
			return nil, nil, err
		}

		publicKey, err := publicKeyFromJWTKey(jwtKey)
		if err != nil {
			return nil, nil, err
		}

		if _, err := m.PublishJWTKey(ctx, publicKey); err != nil {
			return nil, nil, err
		}

		pkixBytes, err := x509.MarshalPKIXPublicKey(jwtKey.Signer.Public())
		if err != nil {
			return nil, nil, err
		}
		return jwtKey, pkixBytes, nil
	}()
	if err != nil {
		m.releaseKeyClaim(ctx, keyKindJWTKey, slotID)
		return err
	}

	slot.issuedAt = now
	slot.jwtKey = jwtKey
	slot.status = journal.Status_PREPARED
	slot.authorityID = jwtKey.Kid
	slot.notAfter = jwtKey.NotAfter

	newEntries, err = m.commitPreparedKey(ctx, keyKindJWTKey, slotID, func(entries *journal.Entries) {
		entries.JwtKeys = append(entries.JwtKeys, &journal.JWTKeyEntry{
			SlotId:      slotID,
			IssuedAt:    now.Unix(),
			Kid:         jwtKey.Kid,
			PublicKey:   pkixBytes,
			NotAfter:    jwtKey.NotAfter.Unix(),
			Status:      journal.Status_PREPARED,
			AuthorityId: jwtKey.Kid,
		})
		if exceeded := len(entries.JwtKeys) - journalCap; exceeded > 0 {
			entries.JwtKeys = slices.Clone(entries.JwtKeys[exceeded:])
		}
	})
	if err != nil {
		return err
	}

	// The slot is filled in place: callers such as the rotator hold on to it
	// across the call.
	*target = *slot
	m.journal.setEntries(newEntries)

	m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:             target.id,
		telemetry.IssuedAt:         target.issuedAt,
		telemetry.Expiration:       target.jwtKey.NotAfter,
		telemetry.LocalAuthorityID: target.authorityID,
	}).Info("JWT key prepared (pool mode)")
	return nil
}

func (m *Manager) ActivateJWTKey(ctx context.Context) {
	if m.IsJWTSVIDsDisabled() {
		return
	}
	m.jwtKeyMutex.RLock()
	defer m.jwtKeyMutex.RUnlock()

	m.activateJWTKey(ctx)
}

func (m *Manager) RotateJWTKey(ctx context.Context) {
	if m.IsJWTSVIDsDisabled() {
		return
	}

	m.jwtKeyMutex.Lock()
	defer m.jwtKeyMutex.Unlock()

	if m.IsPoolMode() {
		m.rotateJWTKeyPoolMode(ctx)
		return
	}

	m.currentJWTKey, m.nextJWTKey = m.nextJWTKey, m.currentJWTKey
	m.nextJWTKey.Reset()

	if err := m.journal.UpdateJWTKeyStatus(ctx, m.nextJWTKey.AuthorityID(), journal.Status_OLD); err != nil {
		m.c.Log.WithError(err).Error("Failed to update status on JWTKey journal entry")
	}

	m.activateJWTKey(ctx)
}

func (m *Manager) rotateJWTKeyPoolMode(ctx context.Context) {
	nextAuthorityID := m.nextJWTKey.AuthorityID()

	var (
		newEntries *journal.Entries
		activated  bool
	)
	err := m.updateSharedJournal(ctx, func(caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
		newEntries, activated = nil, false

		entries := new(journal.Entries)
		if err := proto.Unmarshal(caJournal.Data, entries); err != nil {
			return nil, fmt.Errorf("failed to unmarshal journal entries: %w", err)
		}

		var nextEntry *journal.JWTKeyEntry
		for _, entry := range entries.JwtKeys {
			if entry.AuthorityId == nextAuthorityID {
				nextEntry = entry
			}
		}

		switch {
		case nextEntry == nil:
			return nil, fmt.Errorf("prepared JWT key %q is not in the shared journal", nextAuthorityID)
		case nextEntry.Status == journal.Status_ACTIVE:
			// Already activated by another instance: only local state needs
			// to catch up.
			m.c.Log.Info("JWT key already activated by another instance")
			newEntries = entries
			return nil, nil
		case nextEntry.Status != journal.Status_PREPARED:
			return nil, fmt.Errorf("prepared JWT key %q is no longer prepared in the shared journal", nextAuthorityID)
		}

		for _, entry := range entries.JwtKeys {
			if entry.Status == journal.Status_ACTIVE {
				entry.Status = journal.Status_OLD
			}
		}
		nextEntry.Status = journal.Status_ACTIVE

		data, err := proto.Marshal(entries)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal journal entries: %w", err)
		}
		caJournal.Data = data

		newEntries, activated = entries, true
		return caJournal, nil
	})
	if err != nil {
		m.c.Log.WithError(err).Error("Failed to rotate JWT key in pool mode")
		return
	}

	// The journal is committed: update the local state.
	m.currentJWTKey, m.nextJWTKey = m.nextJWTKey, m.currentJWTKey
	m.nextJWTKey.Reset()
	m.currentJWTKey.status = journal.Status_ACTIVE

	m.journal.setEntries(newEntries)
	m.c.CA.SetJWTKey(m.currentJWTKey.jwtKey)

	if activated {
		m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             m.currentJWTKey.id,
			telemetry.IssuedAt:         m.currentJWTKey.issuedAt,
			telemetry.Expiration:       m.currentJWTKey.jwtKey.NotAfter,
			telemetry.LocalAuthorityID: m.currentJWTKey.authorityID,
		}).Info("JWT key activated (pool mode)")
	}
}

// PublishJWTKey publishes the passed JWK to the upstream server using the configured
// UpstreamAuthority plugin, then appends to the bundle the JWKs returned by the upstream server,
// and finally it returns the updated list of JWT keys contained in the bundle.
//
// The following cases may arise when calling this function:
//
// - The UpstreamAuthority plugin doesn't implement PublishJWTKey, in which case we receive an
// Unimplemented error from the upstream server, and hence we log a one time warning about this,
// append the passed JWK to the bundle, and return the updated list of JWT keys.
//
// - The UpstreamAuthority plugin returned an error, then we return the error.
//
// - There is no UpstreamAuthority plugin configured, then assumes we are the root server and
// just appends the passed JWK to the bundle and returns the updated list of JWT keys.
func (m *Manager) PublishJWTKey(ctx context.Context, jwtKey *common.PublicKey) ([]*common.PublicKey, error) {
	if m.upstreamClient != nil {
		publishCtx, cancel := context.WithTimeout(ctx, publishJWKTimeout)
		defer cancel()
		upstreamJWTKeys, err := m.upstreamClient.PublishJWTKey(publishCtx, jwtKey)
		switch {
		case status.Code(err) == codes.Unimplemented:
			// JWT Key publishing is not supported by the upstream plugin.
			// Issue a one-time warning and then fall through to the
			// appendBundle call below as if an upstream client was not
			// configured so the JWT key gets pushed into the local bundle.
			m.jwtUnimplementedWarnOnce.Do(func() {
				m.c.Log.WithField("plugin_name", m.upstreamPluginName).Warn("UpstreamAuthority plugin does not support JWT-SVIDs. Workloads managed " +
					"by this server may have trouble communicating with workloads outside " +
					"this cluster when using JWT-SVIDs.")
			})
		case err != nil:
			return nil, err
		default:
			return upstreamJWTKeys, nil
		}
	}

	bundle, err := m.appendBundle(ctx, nil, []*common.PublicKey{jwtKey}, nil)
	if err != nil {
		return nil, err
	}

	return bundle.JwtSigningKeys, nil
}

func (m *Manager) GetCurrentWITKeySlot() Slot {
	m.witKeyMutex.RLock()
	defer m.witKeyMutex.RUnlock()

	return m.currentWITKey
}

func (m *Manager) GetNextWITKeySlot() Slot {
	m.witKeyMutex.RLock()
	defer m.witKeyMutex.RUnlock()

	return m.nextWITKey
}

func (m *Manager) PrepareWITKey(ctx context.Context) (err error) {
	if m.IsWITSVIDsDisabled() {
		return nil
	}

	counter := telemetry_server.StartServerCAManagerPrepareWITKeyCall(m.c.Metrics)
	defer counter.Done(&err)

	m.witKeyMutex.Lock()
	defer m.witKeyMutex.Unlock()

	if m.IsPoolMode() {
		return m.prepareWITKeyPoolMode(ctx)
	}

	return m.prepareWITKeyLocal(ctx)
}

func (m *Manager) prepareWITKeyLocal(ctx context.Context) error {
	slot := m.currentWITKey
	if !slot.IsEmpty() {
		slot = m.nextWITKey
	}

	log := m.c.Log.WithField(telemetry.Slot, slot.id)
	log.Debug("Preparing WIT key")

	slot.Reset()

	now := m.c.Clock.Now()
	notAfter := now.Add(m.caTTL)

	km := m.c.Catalog.GetKeyManager()
	signer, err := km.GenerateKey(ctx, slot.KmKeyID(), m.c.WITKeyType)
	if err != nil {
		return err
	}

	witKey, err := newWITKey(signer, notAfter)
	if err != nil {
		return err
	}

	publicKey, err := publicKeyFromWITKey(witKey)
	if err != nil {
		return err
	}

	if _, err := m.PublishWITKey(ctx, publicKey); err != nil {
		return err
	}

	slot.issuedAt = now
	slot.witKey = witKey
	slot.status = journal.Status_PREPARED
	slot.authorityID = witKey.Kid
	slot.notAfter = witKey.NotAfter

	if err := m.journal.AppendWITKey(ctx, slot.id, slot.issuedAt, slot.witKey); err != nil {
		log.WithError(err).Error("Unable to append WIT key to journal")
	}

	m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:             slot.id,
		telemetry.IssuedAt:         slot.issuedAt,
		telemetry.Expiration:       slot.witKey.NotAfter,
		telemetry.LocalAuthorityID: slot.authorityID,
	}).Info("WIT key prepared")
	return nil
}

// prepareWITKeyPoolMode prepares the WIT key while holding the lock on the
// shared journal row. See prepareX509CAPoolMode.
func (m *Manager) prepareWITKeyPoolMode(ctx context.Context) error {
	target := m.currentWITKey
	if !target.IsEmpty() {
		target = m.nextWITKey
	}
	slotID := target.id

	log := m.c.Log.WithField(telemetry.Slot, slotID)
	log.Debug("Preparing WIT key (pool mode)")

	km := m.c.Catalog.GetKeyManager()

	var prepared *witKeySlot
	newEntries, err := m.claimKeyPreparation(ctx, keyKindWITKey, slotID, func(entries *journal.Entries) (bool, bool, error) {
		prepared = nil
		now := m.c.Clock.Now()
		dirty := false
		for _, entry := range entries.WitKeys {
			if entry.SlotId != slotID {
				continue
			}
			switch entry.Status {
			case journal.Status_ACTIVE:
				if entry.NotAfter <= now.Unix() {
					continue
				}
				if target == m.currentWITKey {
					// This instance has no current WIT key yet and another
					// one already activated it: load it instead.
					slot, badReason, err := m.slotLoader.loadWITKeySlotFromEntry(ctx, entry)
					switch {
					case err != nil:
						return false, false, err
					case slot != nil:
						prepared = slot
						continue
					default:
						return false, false, fmt.Errorf("active WIT key in slot %q of the shared journal is unusable: %s", slotID, badReason)
					}
				}
				// Generating the key would replace the active WIT key.
				return false, false, fmt.Errorf("slot %q holds the active WIT key in the shared journal; local state is out of date", slotID)
			case journal.Status_PREPARED:
				// Check if another instance already prepared the key
				slot, badReason, err := m.slotLoader.loadWITKeySlotFromEntry(ctx, entry)
				switch {
				case err != nil:
					return false, false, err
				case slot != nil:
					prepared = slot
				default:
					log.WithField(telemetry.Reason, badReason).Warn("Discarding unusable prepared WIT key from the shared journal")
					entry.Status = journal.Status_OLD
					dirty = true
				}
			default:
			}
		}
		return prepared != nil, dirty, nil
	})
	if err != nil {
		return err
	}
	if prepared != nil {
		log.Info("WIT key already prepared or activated by another instance, loading key")
		// The slot is filled in place: callers such as the rotator hold on to
		// it across the call.
		*target = *prepared
		m.journal.setEntries(newEntries)
		return nil
	}

	// This instance holds the claim to prepare the key, so no other instance
	// generates it in the meantime.
	now := m.c.Clock.Now()
	slot := newWITKeySlot(slotID, m.pool)
	witKey, pkixBytes, err := func() (*ca.WITKey, []byte, error) {
		generateCtx, cancel := context.WithTimeout(ctx, keyGenerationTimeout)
		defer cancel()
		signer, err := km.GenerateKey(generateCtx, slot.KmKeyID(), m.c.WITKeyType)
		if err != nil {
			return nil, nil, err
		}

		witKey, err := newWITKey(signer, now.Add(m.caTTL))
		if err != nil {
			return nil, nil, err
		}

		publicKey, err := publicKeyFromWITKey(witKey)
		if err != nil {
			return nil, nil, err
		}

		if _, err := m.PublishWITKey(ctx, publicKey); err != nil {
			return nil, nil, err
		}

		pkixBytes, err := x509.MarshalPKIXPublicKey(witKey.Signer.Public())
		if err != nil {
			return nil, nil, err
		}
		return witKey, pkixBytes, nil
	}()
	if err != nil {
		m.releaseKeyClaim(ctx, keyKindWITKey, slotID)
		return err
	}

	slot.issuedAt = now
	slot.witKey = witKey
	slot.status = journal.Status_PREPARED
	slot.authorityID = witKey.Kid
	slot.notAfter = witKey.NotAfter

	newEntries, err = m.commitPreparedKey(ctx, keyKindWITKey, slotID, func(entries *journal.Entries) {
		entries.WitKeys = append(entries.WitKeys, &journal.WITKeyEntry{
			SlotId:      slotID,
			IssuedAt:    now.Unix(),
			Kid:         witKey.Kid,
			PublicKey:   pkixBytes,
			NotAfter:    witKey.NotAfter.Unix(),
			Status:      journal.Status_PREPARED,
			AuthorityId: witKey.Kid,
		})
		if exceeded := len(entries.WitKeys) - journalCap; exceeded > 0 {
			entries.WitKeys = slices.Clone(entries.WitKeys[exceeded:])
		}
	})
	if err != nil {
		return err
	}

	// The slot is filled in place: callers such as the rotator hold on to it
	// across the call.
	*target = *slot
	m.journal.setEntries(newEntries)

	m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:             target.id,
		telemetry.IssuedAt:         target.issuedAt,
		telemetry.Expiration:       target.witKey.NotAfter,
		telemetry.LocalAuthorityID: target.authorityID,
	}).Info("WIT key prepared (pool mode)")
	return nil
}

func (m *Manager) ActivateWITKey(ctx context.Context) {
	if m.IsWITSVIDsDisabled() {
		return
	}
	m.witKeyMutex.RLock()
	defer m.witKeyMutex.RUnlock()

	m.activateWITKey(ctx)
}

func (m *Manager) RotateWITKey(ctx context.Context) {
	if m.IsWITSVIDsDisabled() {
		return
	}

	m.witKeyMutex.Lock()
	defer m.witKeyMutex.Unlock()

	if m.IsPoolMode() {
		m.rotateWITKeyPoolMode(ctx)
		return
	}

	m.currentWITKey, m.nextWITKey = m.nextWITKey, m.currentWITKey
	m.nextWITKey.Reset()

	if err := m.journal.UpdateWITKeyStatus(ctx, m.nextWITKey.AuthorityID(), journal.Status_OLD); err != nil {
		m.c.Log.WithError(err).Error("Failed to update status on WITKey journal entry")
	}

	m.activateWITKey(ctx)
}

// PublishWITKey publishes the passed WIT key to the upstream server using the
// configured UpstreamAuthority plugin, then appends to the bundle the WIT keys
// returned by the upstream server, and finally it returns the updated list of
// WIT keys contained in the bundle. It follows the same fallback rules as
// PublishJWTKey.
func (m *Manager) PublishWITKey(ctx context.Context, witKey *common.PublicKey) ([]*common.PublicKey, error) {
	if m.upstreamClient != nil {
		publishCtx, cancel := context.WithTimeout(ctx, publishJWKTimeout)
		defer cancel()
		upstreamWITKeys, err := m.upstreamClient.PublishWITKey(publishCtx, witKey)
		switch {
		case status.Code(err) == codes.Unimplemented:
			m.witUnimplementedWarnOnce.Do(func() {
				m.c.Log.WithField("plugin_name", m.upstreamPluginName).Warn("UpstreamAuthority plugin does not support WIT-SVIDs. Workloads managed " +
					"by this server may have trouble communicating with workloads outside " +
					"this cluster when using WIT-SVIDs.")
			})
		case err != nil:
			return nil, err
		default:
			return upstreamWITKeys, nil
		}
	}

	bundle, err := m.appendBundle(ctx, nil, nil, []*common.PublicKey{witKey})
	if err != nil {
		return nil, err
	}

	return bundle.WitSigningKeys, nil
}

func (m *Manager) rotateWITKeyPoolMode(ctx context.Context) {
	nextAuthorityID := m.nextWITKey.AuthorityID()

	var (
		newEntries *journal.Entries
		activated  bool
	)
	err := m.updateSharedJournal(ctx, func(caJournal *datastore.CAJournal) (*datastore.CAJournal, error) {
		newEntries, activated = nil, false

		entries := new(journal.Entries)
		if err := proto.Unmarshal(caJournal.Data, entries); err != nil {
			return nil, fmt.Errorf("failed to unmarshal journal entries: %w", err)
		}

		var nextEntry *journal.WITKeyEntry
		for _, entry := range entries.WitKeys {
			if entry.AuthorityId == nextAuthorityID {
				nextEntry = entry
			}
		}

		switch {
		case nextEntry == nil:
			return nil, fmt.Errorf("prepared WIT key %q is not in the shared journal", nextAuthorityID)
		case nextEntry.Status == journal.Status_ACTIVE:
			// Already activated by another instance: only local state needs
			// to catch up.
			m.c.Log.Info("WIT key already activated by another instance")
			newEntries = entries
			return nil, nil
		case nextEntry.Status != journal.Status_PREPARED:
			return nil, fmt.Errorf("prepared WIT key %q is no longer prepared in the shared journal", nextAuthorityID)
		}

		for _, entry := range entries.WitKeys {
			if entry.Status == journal.Status_ACTIVE {
				entry.Status = journal.Status_OLD
			}
		}
		nextEntry.Status = journal.Status_ACTIVE

		data, err := proto.Marshal(entries)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal journal entries: %w", err)
		}
		caJournal.Data = data

		newEntries, activated = entries, true
		return caJournal, nil
	})
	if err != nil {
		m.c.Log.WithError(err).Error("Failed to rotate WIT key in pool mode")
		return
	}

	// The journal is committed: update the local state.
	m.currentWITKey, m.nextWITKey = m.nextWITKey, m.currentWITKey
	m.nextWITKey.Reset()
	m.currentWITKey.status = journal.Status_ACTIVE

	m.journal.setEntries(newEntries)
	m.c.CA.SetWITKey(m.currentWITKey.witKey)

	if activated {
		m.c.Log.WithFields(logrus.Fields{
			telemetry.Slot:             m.currentWITKey.id,
			telemetry.IssuedAt:         m.currentWITKey.issuedAt,
			telemetry.Expiration:       m.currentWITKey.witKey.NotAfter,
			telemetry.LocalAuthorityID: m.currentWITKey.authorityID,
		}).Info("WIT key activated (pool mode)")
	}
}

func (m *Manager) SubscribeToLocalBundle(ctx context.Context) error {
	if m.upstreamClient == nil {
		return nil
	}

	// The upstream authority may be unreachable, for example when an upstream
	// server is restarting. Bailing out here would end the task and take the
	// whole server down, so retry with backoff until the subscription succeeds
	// or the context is canceled.
	subscribeBackoff := backoff.NewBackoff(m.c.Clock, subscribeBundleBackoffInterval)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.c.Clock.After(subscribeBackoff.NextBackOff()):
		}

		err := m.upstreamClient.SubscribeToLocalBundle(ctx)
		if err == nil || status.Code(err) == codes.Unimplemented {
			return nil
		}
		m.c.Log.WithError(err).Warn("Failed to subscribe to local bundle updates on upstream authority")
	}
}

func (m *Manager) PruneBundle(ctx context.Context) (err error) {
	counter := telemetry_server.StartCAManagerPruneBundleCall(m.c.Metrics)
	defer counter.Done(&err)

	ds := m.c.Catalog.GetDataStore()
	expiresBefore := m.c.Clock.Now().Add(-safetyThresholdBundle)

	changed, err := ds.PruneBundle(ctx, m.c.TrustDomain.IDString(), expiresBefore)
	if err != nil {
		return fmt.Errorf("unable to prune bundle: %w", err)
	}

	if changed {
		telemetry_server.IncrManagerPrunedBundleCounter(m.c.Metrics)
		m.c.Log.Debug("Expired certificates were successfully pruned from bundle")
		m.bundleUpdated()
	}

	return nil
}

func (m *Manager) PruneCAJournals(ctx context.Context) (err error) {
	counter := telemetry_server.StartCAManagerPruneBundleCall(m.c.Metrics)
	defer counter.Done(&err)

	ds := m.c.Catalog.GetDataStore()
	expiresBefore := m.c.Clock.Now().Add(-safetyThresholdCAJournals)

	err = ds.PruneCAJournals(ctx, expiresBefore.Unix())
	if err != nil {
		return fmt.Errorf("unable to prune CA journals: %w", err)
	}
	return nil
}

// ProcessBundleUpdates Notify any bundle update, or process tainted authorities
func (m *Manager) ProcessBundleUpdates(ctx context.Context) {
	for {
		select {
		case <-m.bundleUpdatedCh:
			if err := m.notifyBundleUpdated(ctx); err != nil {
				m.c.Log.WithError(err).Warn("Failed to notify on bundle update")
			}
		case taintedAuthorities := <-m.taintedUpstreamAuthoritiesCh:
			if err := m.notifyTaintedAuthorities(ctx, taintedAuthorities); err != nil {
				if ctx.Err() != nil {
					return
				}
				m.c.Log.WithError(err).Error("Failed to force intermediate bundle rotation")
			}
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) NotifyBundleLoaded(ctx context.Context) error {
	// if initialization has triggered a "bundle updated" event (e.g. server CA
	// was rotated), we want to drain it now as we're about to emit the initial
	// bundle loaded event.  otherwise, plugins will get an immediate "bundle
	// updated" event right after "bundle loaded".
	m.dropBundleUpdated()

	var bundle *common.Bundle
	return m.notify(ctx, "bundle loaded", true,
		func(ctx context.Context) (err error) {
			bundle, err = m.fetchRequiredBundle(ctx)
			return err
		},
		func(ctx context.Context, n notifier.Notifier) error {
			return n.NotifyAndAdviseBundleLoaded(ctx, bundle)
		},
	)
}

func (m *Manager) activateJWTKey(ctx context.Context) {
	log := m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:             m.currentJWTKey.id,
		telemetry.IssuedAt:         m.currentJWTKey.issuedAt,
		telemetry.Expiration:       m.currentJWTKey.jwtKey.NotAfter,
		telemetry.LocalAuthorityID: m.currentJWTKey.authorityID,
	})
	log.Info("JWT key activated")
	telemetry_server.IncrActivateJWTKeyManagerCounter(m.c.Metrics)

	m.currentJWTKey.status = journal.Status_ACTIVE
	if err := m.journal.UpdateJWTKeyStatus(ctx, m.currentJWTKey.AuthorityID(), journal.Status_ACTIVE); err != nil {
		log.WithError(err).Error("Failed to update to activated status on JWTKey journal entry")
	}

	m.c.CA.SetJWTKey(m.currentJWTKey.jwtKey)
}

func (m *Manager) activateX509CA(ctx context.Context) {
	log := m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:                m.currentX509CA.id,
		telemetry.IssuedAt:            m.currentX509CA.issuedAt,
		telemetry.Expiration:          m.currentX509CA.NotAfter(),
		telemetry.LocalAuthorityID:    m.currentX509CA.authorityID,
		telemetry.UpstreamAuthorityID: m.currentX509CA.upstreamAuthorityID,
	})
	now := m.c.Clock.Now()
	config := m.c.CredBuilder.Config()
	requiredTTL := max(config.X509SVIDTTL, config.AgentSVIDTTL)
	ttlName := "default_x509_svid_ttl"
	if config.AgentSVIDTTL > config.X509SVIDTTL {
		ttlName = "agent_ttl"
	}
	remainingTTL := m.currentX509CA.NotAfter().Sub(now)
	if remainingTTL+time.Second < requiredTTL {
		log.WithFields(logrus.Fields{
			telemetry.Alert:        true,
			telemetry.AlertType:    telemetry.ShortenedLifetimeAlertType,
			telemetry.TTLName:      ttlName,
			telemetry.RequestedTTL: requiredTTL.Seconds(),
			telemetry.EffectiveTTL: remainingTTL.Seconds(),
		}).Warn("Activating X509 CA with insufficient remaining lifetime for configured workload or agent SVID TTLs; shorter lifetimes may be issued")
	}
	log.Info("X509 CA activated")
	telemetry_server.IncrActivateX509CAManagerCounter(m.c.Metrics)

	m.currentX509CA.status = journal.Status_ACTIVE
	if err := m.journal.UpdateX509CAStatus(ctx, m.currentX509CA.AuthorityID(), journal.Status_ACTIVE); err != nil {
		log.WithError(err).Error("Failed to update to activated status on X509CA journal entry")
	}

	expiration := m.currentX509CA.NotAfter()
	telemetry_server.SetX509CARotateGauge(m.c.Metrics, m.c.TrustDomain.Name(), expiration, now)
	m.setX509CARotateMaxTTLGauge(now)
	m.c.Log.WithFields(logrus.Fields{
		telemetry.TrustDomainID: m.c.TrustDomain.IDString(),
		telemetry.TTL:           expiration.Sub(now).Seconds(),
	}).Debug("Successfully rotated X.509 CA")

	m.c.CA.SetX509CA(m.currentX509CA.x509CA)
}

func (m *Manager) setX509CARotateMaxTTLGauge(now time.Time) {
	var expiration time.Time
	if m.currentX509CA != nil && !m.currentX509CA.IsEmpty() {
		expiration = m.currentX509CA.NotAfter()
	}
	if m.nextX509CA != nil && !m.nextX509CA.IsEmpty() && m.nextX509CA.NotAfter().After(expiration) {
		expiration = m.nextX509CA.NotAfter()
	}
	if expiration.IsZero() {
		return
	}
	telemetry_server.SetX509CARotateMaxExpirationGauge(m.c.Metrics, m.c.TrustDomain.Name(), expiration)
	telemetry_server.SetX509CARotateMaxTTLGauge(m.c.Metrics, m.c.TrustDomain.Name(), expiration, now)
}

func (m *Manager) activateWITKey(ctx context.Context) {
	log := m.c.Log.WithFields(logrus.Fields{
		telemetry.Slot:             m.currentWITKey.id,
		telemetry.IssuedAt:         m.currentWITKey.issuedAt,
		telemetry.Expiration:       m.currentWITKey.witKey.NotAfter,
		telemetry.LocalAuthorityID: m.currentWITKey.authorityID,
	})
	log.Info("WIT key activated")
	telemetry_server.IncrActivateWITKeyManagerCounter(m.c.Metrics)

	m.currentWITKey.status = journal.Status_ACTIVE
	if err := m.journal.UpdateWITKeyStatus(ctx, m.currentWITKey.AuthorityID(), journal.Status_ACTIVE); err != nil {
		log.WithError(err).Error("Failed to update to activated status on WITKey journal entry")
	}

	m.c.CA.SetWITKey(m.currentWITKey.witKey)
}

func (m *Manager) bundleUpdated() {
	select {
	case m.bundleUpdatedCh <- struct{}{}:
	default:
	}
}

func (m *Manager) dropBundleUpdated() {
	select {
	case <-m.bundleUpdatedCh:
	default:
	}
}

func (m *Manager) notifyUpstreamAuthoritiesTainted(taintedAuthorities []*x509.Certificate) {
	select {
	case m.taintedUpstreamAuthoritiesCh <- taintedAuthorities:
	default:
	}
}

func (m *Manager) fetchRootCAByAuthorityID(ctx context.Context, authorityID string) (*x509.Certificate, error) {
	bundle, err := m.fetchRequiredBundle(ctx)
	if err != nil {
		return nil, err
	}

	for _, rootCA := range bundle.RootCas {
		if rootCA.TaintedKey {
			cert, err := x509.ParseCertificate(rootCA.DerBytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse RootCA: %w", err)
			}

			skID := x509util.SubjectKeyIDToString(cert.SubjectKeyId)
			if authorityID == skID {
				return cert, nil
			}
		}
	}

	return nil, fmt.Errorf("no tainted root CA found with authority ID: %q", authorityID)
}

func (m *Manager) notifyTaintedAuthorities(ctx context.Context, taintedAuthorities []*x509.Certificate) error {
	taintBackoff := backoff.NewBackoff(
		m.c.Clock,
		taintBackoffInterval,
		backoff.WithMaxElapsedTime(taintBackoffMaxElapsedTime),
	)

	for {
		err := m.processTaintedUpstreamAuthorities(ctx, taintedAuthorities)
		if err == nil {
			break
		}

		nextDuration := taintBackoff.NextBackOff()
		if nextDuration == backoff.Stop {
			return err
		}
		m.c.Log.WithError(err).Warn("Failed to process tainted keys on upstream authority")
		if m.triggerBackOffCh != nil {
			m.triggerBackOffCh <- err
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.c.Clock.After(nextDuration):
			continue
		}
	}

	return nil
}

func (m *Manager) processTaintedUpstreamAuthorities(ctx context.Context, taintedAuthorities []*x509.Certificate) error {
	// Nothing to rotate if no upstream authority is used
	if m.upstreamClient == nil {
		return errors.New("processing of tainted upstream authorities must not be reached when not using an upstream authority; please report this bug")
	}

	if len(taintedAuthorities) == 0 {
		// No tainted keys found
		return nil
	}

	m.c.Log.Debug("Processing tainted keys on upstream authority")

	currentSlotCA := m.currentX509CA.x509CA
	if ok := isX509AuthorityTainted(currentSlotCA, taintedAuthorities); ok {
		m.c.Log.Info("Current root CA is signed by a tainted upstream authority, preparing rotation")
		if ok := m.shouldPrepareX509CA(taintedAuthorities); ok {
			if err := m.PrepareX509CA(ctx); err != nil {
				return fmt.Errorf("failed to prepare x509 authority: %w", err)
			}
		}

		// Activate the prepared X.509 authority
		if err := m.RotateX509CA(ctx); err != nil {
			return err
		}
	}

	// Now that we have rotated the intermediate, we can notify about the
	// tainted authorities, so agents and downstream servers can start forcing
	// the rotation of their SVIDs.
	ds := m.c.Catalog.GetDataStore()
	for _, each := range taintedAuthorities {
		skID := x509util.SubjectKeyIDToString(each.SubjectKeyId)
		if err := ds.TaintX509CA(ctx, m.c.TrustDomain.IDString(), skID); err != nil {
			return fmt.Errorf("could not taint X509 CA in datastore: %w", err)
		}
	}

	// Intermediate is safe. Notify rotator to force rotation
	// of tainted X.509 SVID.
	m.c.CA.NotifyTaintedX509Authorities(taintedAuthorities)

	return nil
}

func (m *Manager) notifyBundleUpdated(ctx context.Context) error {
	var bundle *common.Bundle
	return m.notify(ctx, "bundle updated", false,
		func(ctx context.Context) (err error) {
			bundle, err = m.fetchRequiredBundle(ctx)
			return err
		},
		func(ctx context.Context, n notifier.Notifier) error {
			return n.NotifyBundleUpdated(ctx, bundle)
		},
	)
}

func (m *Manager) notify(ctx context.Context, event string, advise bool, pre func(context.Context) error, do func(context.Context, notifier.Notifier) error) error {
	notifiers := m.c.Catalog.GetNotifiers()
	if len(notifiers) == 0 {
		return nil
	}

	if pre != nil {
		if err := pre(ctx); err != nil {
			return err
		}
	}

	errsCh := make(chan error, len(notifiers))
	for _, n := range notifiers {
		go func(n notifier.Notifier) {
			err := do(ctx, n)
			f := m.c.Log.WithFields(logrus.Fields{
				telemetry.Notifier: n.Name(),
				telemetry.Event:    event,
			})
			if err == nil {
				f.Debug("Notifier handled event")
			} else {
				f := f.WithError(err)
				if advise {
					f.Error("Notifier failed to handle event")
				} else {
					f.Warn("Notifier failed to handle event")
				}
			}
			errsCh <- err
		}(n)
	}

	var allErrs error
	for range notifiers {
		// don't select on the ctx here as we can rely on the plugins to
		// respond to context cancellation and return an error.
		if err := <-errsCh; err != nil {
			allErrs = errors.Join(allErrs, err)
		}
	}
	if allErrs != nil {
		return fmt.Errorf("one or more notifiers returned an error: %w", allErrs)
	}

	return nil
}

func (m *Manager) fetchRequiredBundle(ctx context.Context) (*common.Bundle, error) {
	bundle, err := m.fetchOptionalBundle(ctx)
	if err != nil {
		return nil, err
	}
	if bundle == nil {
		return nil, errors.New("trust domain bundle is missing")
	}
	return bundle, nil
}

func (m *Manager) fetchOptionalBundle(ctx context.Context) (*common.Bundle, error) {
	ds := m.c.Catalog.GetDataStore()
	bundle, err := ds.FetchBundle(ctx, m.c.TrustDomain.IDString())
	if err != nil {
		return nil, err
	}
	return bundle, nil
}

func (m *Manager) upstreamSignX509CA(ctx context.Context, signer crypto.Signer) (*ca.X509CA, error) {
	template, err := m.c.CredBuilder.BuildUpstreamSignedX509CACSR(ctx, credtemplate.UpstreamSignedX509CAParams{
		PublicKey: signer.Public(),
	})
	if err != nil {
		return nil, err
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		return nil, err
	}

	validator := ca.X509CAValidator{
		TrustDomain:   m.c.TrustDomain,
		CredValidator: m.c.CredValidator,
		Signer:        signer,
		Clock:         m.c.Clock,
	}

	var notAfter time.Time
	caChain, err := m.upstreamClient.MintX509CA(ctx, csr, m.caTTL, func(x509CA, upstreamRoots []*x509.Certificate) error {
		var err error
		notAfter, err = validator.ValidateUpstreamX509CA(x509CA, upstreamRoots)
		return err
	})
	if err != nil {
		return nil, err
	}

	return &ca.X509CA{
		Signer:        signer,
		Certificate:   caChain[0],
		UpstreamChain: caChain,
		NotAfter:      notAfter,
	}, nil
}

func (m *Manager) selfSignX509CA(ctx context.Context, signer crypto.Signer) (*ca.X509CA, error) {
	template, err := m.c.CredBuilder.BuildSelfSignedX509CATemplate(ctx, credtemplate.SelfSignedX509CAParams{
		PublicKey: signer.Public(),
	})
	if err != nil {
		return nil, err
	}

	cert, err := x509util.CreateCertificate(template, template, signer.Public(), signer)
	if err != nil {
		return nil, err
	}

	if err := m.c.CredValidator.ValidateX509CA(cert); err != nil {
		return nil, fmt.Errorf("invalid downstream X509 CA: %w", err)
	}

	if _, err := m.appendBundle(ctx, []*x509.Certificate{cert}, nil, nil); err != nil {
		return nil, err
	}

	return &ca.X509CA{
		Signer:      signer,
		Certificate: cert,
		NotAfter:    cert.NotAfter,
	}, nil
}

func (m *Manager) appendBundle(ctx context.Context, caChain []*x509.Certificate, jwtSigningKeys []*common.PublicKey, witSigningKeys []*common.PublicKey) (*common.Bundle, error) {
	var rootCAs []*common.Certificate
	for _, caCert := range caChain {
		rootCAs = append(rootCAs, &common.Certificate{
			DerBytes: caCert.Raw,
		})
	}

	ds := m.c.Catalog.GetDataStore()
	res, err := ds.AppendBundle(ctx, &common.Bundle{
		TrustDomainId:  m.c.TrustDomain.IDString(),
		RootCas:        rootCAs,
		JwtSigningKeys: jwtSigningKeys,
		WitSigningKeys: witSigningKeys,
	})
	if err != nil {
		return nil, err
	}

	m.bundleUpdated()
	return res, nil
}

func (m *Manager) shouldPrepareX509CA(taintedAuthorities []*x509.Certificate) bool {
	slot := m.nextX509CA
	switch {
	case slot.IsEmpty():
		return true
	case slot.Status() == journal.Status_PREPARED:
		isTainted := isX509AuthorityTainted(slot.x509CA, taintedAuthorities)
		m.c.Log.Info("Next authority is tainted, prepare new X.509 authority")
		return isTainted
	default:
		return false
	}
}

type bundleUpdater struct {
	log                         logrus.FieldLogger
	trustDomainID               string
	ds                          datastore.DataStore
	updated                     func()
	upstreamAuthoritiesTainted  func([]*x509.Certificate)
	processedTaintedAuthorities map[string]struct{}
}

func (u *bundleUpdater) SyncX509Roots(ctx context.Context, roots []*x509certificate.X509Authority) error {
	bundle := &common.Bundle{
		TrustDomainId: u.trustDomainID,
		RootCas:       make([]*common.Certificate, 0, len(roots)),
	}

	x509Authorities, err := u.fetchX509Authorities(ctx)
	if err != nil {
		return err
	}

	newAuthorities := make(map[string]struct{}, len(roots))
	var taintedAuthorities []*x509.Certificate
	for _, root := range roots {
		skID := x509util.SubjectKeyIDToString(root.Certificate.SubjectKeyId)
		// Collect all skIDs
		newAuthorities[skID] = struct{}{}

		// Verify if new root ca is tainted
		if root.Tainted {
			// Taint x.509 authority, if required
			if found, ok := x509Authorities[skID]; ok && !found.Tainted {
				_, alreadyProcessed := u.processedTaintedAuthorities[skID]
				if !alreadyProcessed {
					u.processedTaintedAuthorities[skID] = struct{}{}
					// Add to the list of new tainted authorities
					taintedAuthorities = append(taintedAuthorities, found.Certificate)
					u.log.WithField(telemetry.SubjectKeyID, skID).Info("X.509 authority tainted")
				}
				// Prevent to add tainted keys, since status is updated before
				continue
			}
		}

		bundle.RootCas = append(bundle.RootCas, &common.Certificate{
			DerBytes:   root.Certificate.Raw,
			TaintedKey: root.Tainted,
		})
	}

	// Notify about tainted authorities to force the rotation of
	// intermediates and update the database. This is done in a separate thread
	// to prevent agents and downstream servers to start the rotation before the
	// current server starts the rotation of the intermediate.
	if len(taintedAuthorities) > 0 {
		u.upstreamAuthoritiesTainted(taintedAuthorities)
	}

	for skID, authority := range x509Authorities {
		// Only tainted keys can ke revoked
		if authority.Tainted {
			// In case a stored tainted authority is not found,
			// from latest bundle update, then revoke it
			if _, found := newAuthorities[skID]; !found {
				if err := u.ds.RevokeX509CA(ctx, u.trustDomainID, skID); err != nil {
					return fmt.Errorf("failed to revoke a tainted key %q: %w", skID, err)
				}
				u.log.WithField(telemetry.SubjectKeyID, skID).Info("X.509 authority revoked")
			}
		}
	}

	_, err = u.appendBundle(ctx, bundle)
	return err
}

func (u *bundleUpdater) AppendJWTKeys(ctx context.Context, keys []*common.PublicKey) ([]*common.PublicKey, error) {
	bundle, err := u.appendBundle(ctx, &common.Bundle{
		TrustDomainId:  u.trustDomainID,
		JwtSigningKeys: keys,
	})
	if err != nil {
		return nil, err
	}
	return bundle.JwtSigningKeys, nil
}

func (u *bundleUpdater) AppendWITKeys(ctx context.Context, keys []*common.PublicKey) ([]*common.PublicKey, error) {
	bundle, err := u.appendBundle(ctx, &common.Bundle{
		TrustDomainId:  u.trustDomainID,
		WitSigningKeys: keys,
	})
	if err != nil {
		return nil, err
	}
	return bundle.WitSigningKeys, nil
}

func (u *bundleUpdater) LogError(err error, msg string) {
	u.log.WithError(err).Error(msg)
}

func (u *bundleUpdater) fetchX509Authorities(ctx context.Context) (map[string]*x509certificate.X509Authority, error) {
	bundle, err := u.ds.FetchBundle(ctx, u.trustDomainID)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch bundle: %w", err)
	}
	// Bundle not found
	if bundle == nil {
		return nil, nil
	}

	authorities := map[string]*x509certificate.X509Authority{}
	for _, eachRoot := range bundle.RootCas {
		cert, err := x509.ParseCertificate(eachRoot.DerBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse root certificate: %w", err)
		}

		authorities[x509util.SubjectKeyIDToString(cert.SubjectKeyId)] = &x509certificate.X509Authority{
			Certificate: cert,
			Tainted:     eachRoot.TaintedKey,
		}
	}

	return authorities, nil
}

func (u *bundleUpdater) appendBundle(ctx context.Context, bundle *common.Bundle) (*common.Bundle, error) {
	dsBundle, err := u.ds.AppendBundle(ctx, bundle)
	if err != nil {
		return nil, err
	}
	u.updated()
	return dsBundle, nil
}

func newJWTKey(signer crypto.Signer, expiresAt time.Time) (*ca.JWTKey, error) {
	kid, err := newKeyID()
	if err != nil {
		return nil, err
	}

	return &ca.JWTKey{
		Signer:   signer,
		Kid:      kid,
		NotAfter: expiresAt,
	}, nil
}

func newWITKey(signer crypto.Signer, expiresAt time.Time) (*ca.WITKey, error) {
	kid, err := newKeyID()
	if err != nil {
		return nil, err
	}

	return &ca.WITKey{
		Signer:   signer,
		Kid:      kid,
		NotAfter: expiresAt,
	}, nil
}

func newKeyID() (string, error) {
	choices := make([]byte, 32)
	_, err := rand.Read(choices)
	if err != nil {
		return "", err
	}
	return keyIDFromBytes(choices), nil
}

func keyIDFromBytes(choices []byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	buf := new(bytes.Buffer)
	for _, choice := range choices {
		buf.WriteByte(alphabet[int(choice)%len(alphabet)])
	}
	return buf.String()
}

func publicKeyFromJWTKey(jwtKey *ca.JWTKey) (*common.PublicKey, error) {
	pkixBytes, err := x509.MarshalPKIXPublicKey(jwtKey.Signer.Public())
	if err != nil {
		return nil, err
	}

	return &common.PublicKey{
		PkixBytes: pkixBytes,
		Kid:       jwtKey.Kid,
		NotAfter:  jwtKey.NotAfter.Unix(),
	}, nil
}

func publicKeyFromWITKey(witKey *ca.WITKey) (*common.PublicKey, error) {
	pkixBytes, err := x509.MarshalPKIXPublicKey(witKey.Signer.Public())
	if err != nil {
		return nil, err
	}

	return &common.PublicKey{
		PkixBytes: pkixBytes,
		Kid:       witKey.Kid,
		NotAfter:  witKey.NotAfter.Unix(),
	}, nil
}

// isX509AuthorityTainted verifies if the provided X.509 authority is tainted
func isX509AuthorityTainted(x509CA *ca.X509CA, taintedAuthorities []*x509.Certificate) bool {
	rootPool := x509.NewCertPool()
	for _, taintedKey := range taintedAuthorities {
		rootPool.AddCert(taintedKey)
	}

	intermediatePool := x509.NewCertPool()
	for _, intermediateCA := range x509CA.UpstreamChain {
		intermediatePool.AddCert(intermediateCA)
	}

	// Verify certificate chain, using tainted authority as root
	_, err := x509CA.Certificate.Verify(x509.VerifyOptions{
		Intermediates: intermediatePool,
		Roots:         rootPool,
	})

	return err == nil
}
