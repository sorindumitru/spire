package credentialcomposer

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"github.com/spiffe/spire/pkg/common/catalog"
)

type CredentialComposer interface {
	catalog.PluginInfo

	ComposeServerX509CA(ctx context.Context, attributes X509CAAttributes) (X509CAAttributes, error)
	ComposeServerX509SVID(ctx context.Context, attributes X509SVIDAttributes) (X509SVIDAttributes, error)
	ComposeAgentX509SVID(ctx context.Context, id spiffeid.ID, publicKey crypto.PublicKey, node *Agent, attributes X509SVIDAttributes) (X509SVIDAttributes, error)
	ComposeWorkloadX509SVID(ctx context.Context, id spiffeid.ID, publicKey crypto.PublicKey, node *Agent, attributes X509SVIDAttributes) (X509SVIDAttributes, error)
	ComposeWorkloadJWTSVID(ctx context.Context, id spiffeid.ID, node *Agent, attributes JWTSVIDAttributes) (JWTSVIDAttributes, error)
}

// Agent on whose behalf an SVID is minted.
type Agent struct {
	ID        spiffeid.ID
	Selectors []*types.Selector
}

type X509CAAttributes struct {
	Subject         pkix.Name
	Policies        []x509.OID
	ExtraExtensions []pkix.Extension
}

type X509SVIDAttributes struct {
	Subject         pkix.Name
	DNSNames        []string
	ExtraExtensions []pkix.Extension
}

type JWTSVIDAttributes struct {
	Claims map[string]any
}
