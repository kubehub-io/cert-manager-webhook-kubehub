package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	whapi "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	acme "github.com/cert-manager/cert-manager/test/acme"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// fakeZone is an in-memory DNS zone serving TXT records. The fake
// controller below publishes/removes records here as it observes
// DNS01Challenge CRs, mimicking the KubeHub control plane.
type fakeZone struct {
	mu  sync.Mutex
	txt map[string]map[string]bool
}

func newFakeZone() *fakeZone {
	return &fakeZone{txt: map[string]map[string]bool{}}
}

func normalizeFQDN(fqdn string) string {
	return strings.ToLower(strings.TrimSuffix(fqdn, "."))
}

func (z *fakeZone) set(fqdn, value string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	name := normalizeFQDN(fqdn)
	if z.txt[name] == nil {
		z.txt[name] = map[string]bool{}
	}
	z.txt[name][value] = true
}

func (z *fakeZone) remove(fqdn, value string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	name := normalizeFQDN(fqdn)
	delete(z.txt[name], value)
	if len(z.txt[name]) == 0 {
		delete(z.txt, name)
	}
}

func (z *fakeZone) handler(w dns.ResponseWriter, r *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(r)
	if len(r.Question) == 0 {
		_ = w.WriteMsg(msg)
		return
	}

	q := r.Question[0]
	name := normalizeFQDN(q.Name)

	z.mu.Lock()
	values, ok := z.txt[name]
	z.mu.Unlock()

	if q.Qtype == dns.TypeTXT {
		if !ok {
			msg.Rcode = dns.RcodeNameError
		} else {
			for value := range values {
				msg.Answer = append(msg.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{value},
				})
			}
		}
	} else if !ok {
		msg.Rcode = dns.RcodeNameError
	}

	_ = w.WriteMsg(msg)
}

func (z *fakeZone) start(t *testing.T) string {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP for fake DNS server: %v", err)
	}

	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(z.handler)}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
	})

	return pc.LocalAddr().String()
}

// controllerWrapper wraps the real solver and simulates the KubeHub
// controller: it watches DNS01Challenge CRs in the envtest cluster,
// publishes/removes TXT records in the fake zone, and reports the
// Processed condition the solver waits on.
type controllerWrapper struct {
	solver *kubehubDNSProviderSolver
	zone   *fakeZone
}

func (w *controllerWrapper) Name() string {
	return w.solver.Name()
}

func (w *controllerWrapper) Present(ch *whapi.ChallengeRequest) error {
	return w.solver.Present(ch)
}

func (w *controllerWrapper) CleanUp(ch *whapi.ChallengeRequest) error {
	return w.solver.CleanUp(ch)
}

func (w *controllerWrapper) Initialize(cfg *rest.Config, stopCh <-chan struct{}) error {
	if err := w.solver.Initialize(cfg, stopCh); err != nil {
		return err
	}
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	go w.runController(client, stopCh)
	return nil
}

func (w *controllerWrapper) runController(client dynamic.Interface, stopCh <-chan struct{}) {
	resource := client.Resource(dns01ChallengeGVR).Namespace(challengeNamespace)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			w.reconcileOnce(resource)
		}
	}
}

func (w *controllerWrapper) reconcileOnce(resource dynamic.ResourceInterface) {
	ctx := context.Background()
	list, err := resource.List(ctx, metav1.ListOptions{})
	if err != nil {
		return
	}

	for i := range list.Items {
		obj := &list.Items[i]
		action, _, _ := unstructured.NestedString(obj.Object, "spec", "action")
		fqdn, _, _ := unstructured.NestedString(obj.Object, "spec", "resolvedFQDN")
		key, _, _ := unstructured.NestedString(obj.Object, "spec", "key")

		switch action {
		case string(whapi.ChallengeActionPresent):
			w.zone.set(fqdn, key)
		case string(whapi.ChallengeActionCleanUp):
			w.zone.remove(fqdn, key)
		default:
			continue
		}

		updated := obj.DeepCopy()
		conditions := []interface{}{
			map[string]interface{}{
				"type":               processedCondition,
				"status":             string(metav1.ConditionTrue),
				"reason":             "KubeHubControllerProcessed",
				"message":            "fake controller processed challenge",
				"lastTransitionTime": time.Now().UTC().Format(time.RFC3339),
				"observedGeneration": updated.GetGeneration(),
			},
		}
		_ = unstructured.SetNestedSlice(updated.Object, conditions, "status", "conditions")
		_ = unstructured.SetNestedField(updated.Object, updated.GetGeneration(), "status", "observedGeneration")
		_, _ = resource.Update(ctx, updated, metav1.UpdateOptions{})
	}
}

// TestConformanceBasic runs cert-manager's official DNS01 solver
// conformance fixture (Present record -> DNS propagation -> CleanUp ->
// record deleted) against a local envtest control plane, with the
// solver writing real DNS01Challenge CRs and a fake controller + fake
// DNS server standing in for the KubeHub control plane.
func TestConformanceBasic(t *testing.T) {
	zone := newFakeZone()
	dnsAddr := zone.start(t)

	solver := &controllerWrapper{
		solver: &kubehubDNSProviderSolver{},
		zone:   zone,
	}

	fixture := acme.NewFixture(solver,
		acme.SetResolvedZone("example.com."),
		acme.SetDNSName("example.com"),
		acme.SetDNSChallengeKey("test-challenge-key"),
		acme.SetConfig(map[string]any{}),
		acme.SetDNSServer(dnsAddr),
		acme.SetUseAuthoritative(false),
		acme.SetPollInterval(500*time.Millisecond),
		acme.SetPropagationLimit(60*time.Second),
		acme.SetManifestPath("testdata/fixtures"),
	)

	fixture.RunBasic(t)
}
