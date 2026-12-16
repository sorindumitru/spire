package fakecredentialcomposer

import (
	"context"
	"crypto"
	"sync"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire/pkg/server/plugin/credentialcomposer"
)

// Recorder is a credential composer that records the attested node passed
// to each call and returns the attributes unchanged.
type Recorder struct {
	mu                  sync.Mutex
	agentX509SVIDNodes  []*credentialcomposer.Agent
	workloadX509Nodes   []*credentialcomposer.Agent
	workloadJWTSVIDNode []*credentialcomposer.Agent
}

func (r *Recorder) Name() string { return "recorder" }
func (r *Recorder) Type() string { return "CredentialComposer" }

func (r *Recorder) ComposeServerX509CA(_ context.Context, attributes credentialcomposer.X509CAAttributes) (credentialcomposer.X509CAAttributes, error) {
	return attributes, nil
}

func (r *Recorder) ComposeServerX509SVID(_ context.Context, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	return attributes, nil
}

func (r *Recorder) ComposeAgentX509SVID(_ context.Context, _ spiffeid.ID, _ crypto.PublicKey, node *credentialcomposer.Agent, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.agentX509SVIDNodes = append(r.agentX509SVIDNodes, node)
	return attributes, nil
}

func (r *Recorder) ComposeWorkloadX509SVID(_ context.Context, _ spiffeid.ID, _ crypto.PublicKey, node *credentialcomposer.Agent, attributes credentialcomposer.X509SVIDAttributes) (credentialcomposer.X509SVIDAttributes, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.workloadX509Nodes = append(r.workloadX509Nodes, node)
	return attributes, nil
}

func (r *Recorder) ComposeWorkloadJWTSVID(_ context.Context, _ spiffeid.ID, node *credentialcomposer.Agent, attributes credentialcomposer.JWTSVIDAttributes) (credentialcomposer.JWTSVIDAttributes, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.workloadJWTSVIDNode = append(r.workloadJWTSVIDNode, node)
	return attributes, nil
}

// AgentX509SVIDNodes returns and clears the nodes recorded for agent X509-SVIDs.
func (r *Recorder) AgentX509SVIDNodes() []*credentialcomposer.Agent {
	return r.take(&r.agentX509SVIDNodes)
}

// WorkloadX509SVIDNodes returns and clears the nodes recorded for workload X509-SVIDs.
func (r *Recorder) WorkloadX509SVIDNodes() []*credentialcomposer.Agent {
	return r.take(&r.workloadX509Nodes)
}

// WorkloadJWTSVIDNodes returns and clears the nodes recorded for workload JWT-SVIDs.
func (r *Recorder) WorkloadJWTSVIDNodes() []*credentialcomposer.Agent {
	return r.take(&r.workloadJWTSVIDNode)
}

func (r *Recorder) take(nodes *[]*credentialcomposer.Agent) []*credentialcomposer.Agent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := *nodes
	*nodes = nil
	return out
}
