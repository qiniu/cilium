// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package endpoint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cilium/hive/cell"
	"github.com/vishvananda/netlink"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	k8sTypes "k8s.io/apimachinery/pkg/types"

	"github.com/cilium/cilium/api/v1/models"
	"github.com/cilium/cilium/pkg/annotation"
	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/controller"
	linuxrouting "github.com/cilium/cilium/pkg/datapath/linux/routing"
	"github.com/cilium/cilium/pkg/datapath/linux/safenetlink"
	datapath "github.com/cilium/cilium/pkg/datapath/types"
	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	"github.com/cilium/cilium/pkg/eventqueue"
	"github.com/cilium/cilium/pkg/fqdn"
	"github.com/cilium/cilium/pkg/fqdn/restore"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/cache"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	ipamOption "github.com/cilium/cilium/pkg/ipam/option"
	"github.com/cilium/cilium/pkg/ipcache"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/labelsfilter"
	"github.com/cilium/cilium/pkg/lock"
	"github.com/cilium/cilium/pkg/logging"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/mac"
	"github.com/cilium/cilium/pkg/maps/ctmap"
	"github.com/cilium/cilium/pkg/maps/lxcmap"
	"github.com/cilium/cilium/pkg/maps/policymap"
	"github.com/cilium/cilium/pkg/metrics"
	monitoragent "github.com/cilium/cilium/pkg/monitor/agent"
	"github.com/cilium/cilium/pkg/monitor/notifications"
	"github.com/cilium/cilium/pkg/nativevpc"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/proxy/accesslog"
	"github.com/cilium/cilium/pkg/time"
	"github.com/cilium/cilium/pkg/trigger"
	"github.com/cilium/cilium/pkg/types"
	wgTypes "github.com/cilium/cilium/pkg/wireguard/types"
)

const (
	maxLogs = 256

	resolveIdentity = "resolve-identity"
	resolveLabels   = "resolve-labels"
)

const (
	// PropertyFakeEndpoint marks the endpoint as being "fake". By "fake" it
	// means that it doesn't have any datapath bpf programs regenerated.
	PropertyFakeEndpoint = "property-fake-endpoint"

	// PropertyAtHostNS is used for endpoints that are reached via the host networking
	// namespace, but have their own IP(s) from the node's pod CIDR range
	PropertyAtHostNS = "property-at-host-network-namespace"

	// PropertyWithouteBPFDatapath marks the endpoint that doesn't contain a
	// eBPF datapath program.
	PropertyWithouteBPFDatapath = "property-without-bpf-endpoint"

	// PropertySkipBPFPolicy will mark the endpoint to skip ebpf
	// policy regeneration.
	PropertySkipBPFPolicy = "property-skip-bpf-policy"

	// PropertySkipBPFRegeneration will mark the endpoint to skip ebpf
	// regeneration.
	PropertySkipBPFRegeneration = "property-skip-bpf-regeneration"

	// PropertyCEPOwner will be able to store the CEP owner for this endpoint.
	PropertyCEPOwner = "property-cep-owner"

	// PropertyCEPName contains the CEP name for this endpoint.
	PropertyCEPName = "property-cep-name"

	// PropertySkipMasqueradeV4 will mark the endpoint to skip IPv4 masquerade.
	PropertySkipMasqueradeV4 = "property-skip-masquerade-v4"
	// PropertySkipMasqueradeV6 will mark the endpoint to skip IPv6 masquerade.
	PropertySkipMasqueradeV6 = "property-skip-masquerade-v6"
)

var (
	EndpointMutableOptionLibrary = option.GetEndpointMutableOptionLibrary()

	resolveIdentityControllerGroup = controller.NewGroup(resolveIdentity)

	resolveLabelsControllerGroup = controller.NewGroup(resolveLabels)
)

// State is an enumeration for possible endpoint states.
type State string

const (
	// StateWaitingForIdentity is used to set if the endpoint is waiting
	// for an identity from the KVStore.
	StateWaitingForIdentity = State(models.EndpointStateWaitingDashForDashIdentity)

	// StateReady specifies if the endpoint is ready to be used.
	StateReady = State(models.EndpointStateReady)

	// StateWaitingToRegenerate specifies when the endpoint needs to be regenerated, but regeneration has not started yet.
	StateWaitingToRegenerate = State(models.EndpointStateWaitingDashToDashRegenerate)

	// StateRegenerating specifies when the endpoint is being regenerated.
	StateRegenerating = State(models.EndpointStateRegenerating)

	// StateDisconnecting indicates that the endpoint is being disconnected
	StateDisconnecting = State(models.EndpointStateDisconnecting)

	// StateDisconnected is used to set the endpoint is disconnected.
	StateDisconnected = State(models.EndpointStateDisconnected)

	// StateRestoring is used to set the endpoint is being restored.
	StateRestoring = State(models.EndpointStateRestoring)

	// StateInvalid is used when an endpoint failed during creation due to
	// invalid data.
	StateInvalid = State(models.EndpointStateInvalid)
)

// compile time interface check
var _ notifications.RegenNotificationInfo = (*Endpoint)(nil)

// Endpoint represents a container or similar which can be individually
// addresses on L3 with its own IP addresses. This structured is managed by the
// endpoint manager in pkg/endpointmanager.
//
// The representation of the Endpoint which is serialized to disk for restore
// purposes is the serializableEndpoint type in this package.
type Endpoint struct {
	dnsRulesAPI      DNSRulesAPI
	loader           datapath.Loader
	orchestrator     datapath.Orchestrator
	compilationLock  datapath.CompilationLock
	bandwidthManager datapath.BandwidthManager
	ipTablesManager  datapath.IptablesManager
	identityManager  identitymanager.IDManager
	monitorAgent     monitoragent.Agent
	wgConfig         wgTypes.WireguardConfig
	ipsecConfig      datapath.IPsecConfig
	lxcMap           lxcmap.Map

	epBuildQueue EndpointBuildQueue

	policyRepo policy.PolicyRepository

	// namedPortsGetter can get the ipcache.IPCache object.
	namedPortsGetter namedPortsGetter

	// kvstoreSyncher updates the kvstore (e.g., etcd) with up-to-date
	// information about endpoints. Initialized by manager.expose.
	kvstoreSyncher *ipcache.IPIdentitySynchronizer

	// identitySyncs holds the written scope of each ipcache identity sync
	// controller (see identitySyncState). The map is protected by mutex; each
	// state is used only by its controller's goroutine.
	identitySyncs map[string]*identitySyncState

	// restoredFromVNI is the scope restore moved the endpoint away from, so
	// that the first identity sync removes the entry the previous agent wrote
	// under it. Protected by mutex.
	restoredFromVNI uint64

	// ID of the endpoint, unique in the scope of the node
	ID uint16

	// createdAt stores the time the endpoint was created. This value is
	// recalculated on endpoint restore.
	createdAt time.Time

	initialEnvoyPolicyComputed chan struct{}

	// mutex protects write operations to this endpoint structure
	mutex lock.RWMutex

	// containerName is the name given to the endpoint by the container runtime.
	// It is not mutable once set, but is not set on the initial endpoint creation
	// when using the docker plugin. CNI-based clusters (read: all clusters) set
	// this on endpoint creation.
	containerName atomic.Pointer[string]

	// containerID is the container ID that docker has assigned to the endpoint.
	// It is not mutable once set, but is not set on the initial endpoint creation
	// when using the docker plugin. CNI-based clusters (read: all clusters) set
	// this on endpoint creation.
	containerID atomic.Pointer[string]

	// dockerNetworkID is the network ID of the libnetwork network if the
	// endpoint is a docker managed container which uses libnetwork
	// Constant after endpoint creation / restoration.
	dockerNetworkID string

	// dockerEndpointID is the Docker network endpoint ID if managed by
	// libnetwork.
	// immutable.
	dockerEndpointID string

	// ifName is the name of the host facing interface (veth pair) which
	// connects into the endpoint
	ifName string

	// ifIndex is the interface index of the host face interface (veth pair)
	ifIndex int

	// containerIfName is the name of the container facing interface (veth pair).
	// Immutable after Endpoint creation.
	containerIfName string

	// containerNetnsPath is the path to the container's network namespace.
	// Immutable after Endpoint creation.
	containerNetnsPath string

	// parentIfIndex is the interface index of the network device over which traffic
	// with the source endpoints IP should egress when that traffic is not masqueraded.
	parentIfIndex int

	// disableLegacyIdentifiers disables lookup using legacy endpoint identifiers
	// (container name, container id, pod name) for this endpoint.
	// Immutable after Endpoint creation.
	disableLegacyIdentifiers bool

	// labels is the endpoint's label configuration
	labels labels.OpLabels

	// identityRevision is incremented each time the identity label
	// information of the endpoint has changed
	identityRevision int

	// bps is the egress rate of the endpoint
	bps uint64

	// ingressBps is the ingress rate of the endpoint
	ingressBps uint64

	// mac is the MAC address of the endpoint
	// Constant after endpoint creation / restoration.
	mac mac.MAC // Container MAC address.

	// IPv6 is the IPv6 address of the endpoint.
	// Constant after endpoint creation / restoration.
	IPv6 netip.Addr

	// IPv6IPAMPool is the IPAM address pool from which the IPv6 address has been allocated from.
	// Constant after endpoint creation / restoration.
	IPv6IPAMPool string

	// IPv4 is the IPv4 address of the endpoint.
	// Constant after endpoint creation / restoration.
	IPv4 netip.Addr

	// IPv4IPAMPool is the IPAM address pool from which the IPv4 address has been allocated from.
	// Constant after endpoint creation / restoration.
	IPv4IPAMPool string

	// VNIID is the VNI (Virtual Network Identifier) for native-vpc mode.
	// Used to distinguish endpoints with overlapping IPs in different VPCs.
	// Constant after endpoint creation / restoration.
	VNIID uint64

	// nodeMAC is the MAC of the node (agent). The MAC is different for every endpoint (veth),
	// or it may be all zeroes (netkit). Constant after endpoint creation / restoration.
	nodeMAC mac.MAC

	// SecurityIdentity is the security identity of this endpoint. This is computed from
	// the endpoint's labels.
	SecurityIdentity *identity.Identity `json:"SecLabel"`

	// nativeVPCSGRevision orders annotation-owned SG updates. It is
	// incremented under e.mutex whenever the Pod watcher records a newer Pod
	// snapshot or the endpoint's SG identity labels change.
	nativeVPCSGRevision uint64

	// identitySet is used to keep track of whether the SecurityIdentity of an endpoint
	// has been added to the identity manager. This is only false for new endpoints without an identity or
	// on endpoints that have been restored. We do this to ensure we only remove it from
	// the identity manager if we are sure it was added.
	identitySet bool

	// policyMapFactory is used to create endpoint policy maps
	policyMapFactory policymap.Factory

	// policyMap is the policy related state of the datapath including
	// reference to all policy related BPF
	policyMap *policymap.PolicyMap

	// PolicyMapPressureUpdater updates the policymap pressure metric.
	PolicyMapPressureUpdater policyMapPressureUpdater

	// Options determine the datapath configuration of the endpoint.
	Options *option.IntOptions

	// status contains the last n state transitions this endpoint went through
	status *EndpointStatus

	// DNSRules is the collection of current endpoint-specific DNS proxy
	// rules that conform to using restore.PortProto V1 (that is, they do
	// **not** take protocol into account). These can be restored during
	// Cilium restart.
	// TODO: This can be removed when 1.16 is deprecated.
	DNSRules restore.DNSRules

	// DNSRulesV2 is the collection of current endpoint-specific DNS proxy
	// rules that conform to using restore.PortProto V2 (that is, they take
	// protocol into account). These can be restored during Cilium restart.
	DNSRulesV2 restore.DNSRules

	// DNSHistory is the collection of still-valid DNS responses intercepted for
	// this endpoint.
	DNSHistory *fqdn.DNSCache

	// DNSZombies is the collection of DNS IPs that have expired in or been
	// evicted from DNSHistory. They are held back from deletion until we can
	// confirm that no existing connection is using them.
	DNSZombies *fqdn.DNSZombieMappings

	// dnsHistoryTrigger is the trigger to write down the ep_config.h to make
	// sure that restores when DNS policy is in there are correct
	dnsHistoryTrigger atomic.Pointer[trigger.Trigger]

	// state is the state the endpoint is in. See setState()
	state State

	// bpfHeaderfileHash is the hash of the last BPF headerfile that has been
	// compiled and installed.
	bpfHeaderfileHash string

	// K8sPodName is the Kubernetes pod name of the endpoint.
	// Immutable after Endpoint creation.
	K8sPodName string

	// K8sNamespace is the Kubernetes namespace of the endpoint.
	// Immutable after Endpoint creation.
	K8sNamespace string

	// K8sUID is the Kubernetes UID of the pod. Passed directly from the CNI.
	// Immutable after Endpoint creation.
	K8sUID string

	// lockdown indicates whether the endpoint is locked down or not do to
	// a policy map overflow.
	lockdown bool

	// pod
	pod atomic.Pointer[slim_corev1.Pod]

	// k8sPorts contains container ports associated in the pod.
	// It is used to enforce k8s network policies with port names.
	k8sPorts atomic.Pointer[types.NamedPortMap]

	// logLimiter rate limits potentially repeating warning logs
	logLimiter logging.Limiter

	// policyRevision is the policy revision this endpoint is currently on
	// to modify this field please use endpoint.setPolicyRevision instead.
	//
	// To write, both ep.mutex and ep.buildMutex must be held.
	policyRevision uint64

	// policyRevisionSignals contains a map of PolicyRevision signals that
	// should be triggered once the policyRevision reaches the wanted wantedRev.
	policyRevisionSignals map[*policySignal]bool

	// proxyPolicyRevision is the policy revision that has been applied to
	// the proxy.
	proxyPolicyRevision uint64

	// proxyStatisticsMutex is the mutex that must be held to read or write
	// proxyStatistics.
	// No other locks may be taken while holding proxyStatisticsMutex.
	proxyStatisticsMutex lock.RWMutex

	proxy EndpointProxy

	// proxyStatistics contains statistics of proxy redirects.
	// They keys in this map are policy.ProxyIDs.
	// You must hold Endpoint.proxyStatisticsMutex to read or write it.
	proxyStatistics map[string]*models.ProxyStatistics

	// nextPolicyRevision is the policy revision that the endpoint has
	// updated to and that will become effective with the next regenerate.
	// Must hold the endpoint mutex *and* buildMutex to write, and either to read.
	nextPolicyRevision uint64

	// forcePolicyCompute full endpoint policy recomputation
	// Set when endpoint options have been changed. Cleared right before releasing the
	// endpoint mutex after policy recalculation.
	forcePolicyCompute bool

	// buildMutex synchronizes builds of individual endpoints and locks out
	// deletion during builds
	buildMutex lock.Mutex

	// loggerAttrs are attributes.
	loggerAttrs lock.Map[string, any]

	// loggerAttrs are attributes.
	policyLoggerAttrs lock.Map[string, any]

	// logger is a logrus object with fields set to report an endpoints information.
	// This must only be accessed with atomic.LoadPointer/StorePointer.
	// 'mutex' must be Lock()ed to synchronize stores. No lock needs to be held
	// when loading this pointer.
	logger atomic.Pointer[slog.Logger]

	// logger is a logrus object with fields set to report an endpoints information.
	// This must only be accessed with atomic.LoadPointer/StorePointer.
	// 'mutex' must be Lock()ed to synchronize stores. No lock needs to be held
	// when loading this pointer.
	loggerNoSubsys atomic.Pointer[slog.Logger]

	basePolicyLogger atomic.Pointer[slog.Logger]

	// Points to a shared policy debug log file.
	policyDebugLog io.Writer

	// policyLogger is a logrus object with fields set to report an endpoints information.
	// This must only be accessed with atomic LoadPointer/StorePointer.
	// 'mutex' must be Lock()ed to synchronize stores. No lock needs to be held
	// when loading this pointer.
	policyLogger atomic.Pointer[slog.Logger]

	// controllers is the list of async controllers syncing the endpoint to
	// other resources
	controllers *controller.Manager

	// ctCleaned indicates whether the conntrack table has already been
	// cleaned when this endpoint was first created
	ctCleaned bool

	hasBPFProgram chan struct{}

	// desiredPolicy is the policy calculated during regeneration. After
	// successful regeneration, it is copied to realizedPolicy
	// To write, both ep.mutex and ep.buildMutex must be held.
	desiredPolicy *policy.EndpointPolicy

	// realizedPolicy is the policy that has most recently been applied.
	// ep.mutex must be held.
	realizedPolicy *policy.EndpointPolicy

	eventQueue *eventqueue.EventQueue

	// skippedRegenerationLevel is the DatapathRegenerationLevel of the regeneration event that
	// was skipped due to another regeneration event already being queued, as indicated by
	// state. A lower-level current regeneration is bumped to this level to cover for the
	// skipped regeneration levels.
	skippedRegenerationLevel regeneration.DatapathRegenerationLevel

	// DatapathConfiguration is the endpoint's datapath configuration as
	// passed in via the plugin that created the endpoint, e.g. the CNI
	// plugin which performed the plumbing will enable certain datapath
	// features according to the mode selected.
	DatapathConfiguration models.EndpointDatapathConfiguration

	aliveCtx        context.Context
	aliveCancel     context.CancelFunc
	regenFailedChan chan struct{}

	allocator cache.IdentityAllocator

	isIngress bool
	isHost    bool

	noTrackPort uint16

	// mutable! must hold the endpoint lock to read
	ciliumEndpointUID k8sTypes.UID

	// properties is used to store some internal properties about this Endpoint.
	properties map[string]any

	// Root scope for all of this endpoints reporters.
	reporterScope       cell.Health
	closeHealthReporter func()

	// NetNsCookie is the network namespace cookie of the Endpoint.
	NetNsCookie uint64

	ctMapGC ctmap.GCRunner
}

// GetPolicyNames returns the policy names for this endpoint.
// For Endpoint, the policy names are the IP addresses of the endpoint.
func (e *Endpoint) GetPolicyNames() []string {
	var ips []string
	if ipv6 := e.GetIPv6Address(); ipv6 != "" {
		ips = append(ips, ipv6)
	}
	if ipv4 := e.GetIPv4Address(); ipv4 != "" {
		ips = append(ips, ipv4)
	}
	return ips
}

func (e *Endpoint) GetReporter(name string) cell.Health {
	if e.reporterScope == nil {
		_, h := cell.NewSimpleHealth()
		return h.NewScope(name)
	}
	return e.reporterScope.NewScope(name)
}

func (e *Endpoint) InitEndpointHealth(parent cell.Health) {
	if parent == nil {
		_, parent = cell.NewSimpleHealth()
	}
	s := parent.NewScope(fmt.Sprintf("cilium-endpoint-%d (%s)", e.ID, e.GetK8sNamespaceAndPodName()))
	if s != nil {
		e.closeHealthReporter = s.Close
		e.reporterScope = s
	}
}

func (e *Endpoint) Close() {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	if e.closeHealthReporter != nil {
		e.closeHealthReporter()
	}

	if e.PolicyMapPressureUpdater != nil {
		e.PolicyMapPressureUpdater.Remove(e.ID)
	}
}

type namedPortsGetter interface {
	GetNamedPorts() (npm types.NamedPortMultiMap)
}

type DNSRulesAPI interface {
	// GetDNSRules creates a fresh copy of DNS rules that can be used when
	// endpoint is restored on a restart.
	// The endpoint lock must not be held while calling this function.
	GetDNSRules(epID uint16) restore.DNSRules

	// RemoveRestoredDNSRules removes any restored DNS rules for
	// this endpoint from the DNS proxy.
	RemoveRestoredDNSRules(epID uint16)
}

// EndpointSyncControllerName returns the controller name to synchronize
// endpoint in to kubernetes.
func EndpointSyncControllerName(epID uint16) string {
	return "sync-to-k8s-ciliumendpoint (" + strconv.FormatUint(uint64(epID), 10) + ")"
}

// UpdateController updates the controller with the specified name with the
// provided list of parameters in endpoint's list of controllers.
func (e *Endpoint) UpdateController(name string, params controller.ControllerParams) {
	params.Context = e.aliveCtx
	e.controllers.UpdateController(name, params)
}

// GetIfIndex returns the ifIndex for this endpoint.
func (e *Endpoint) GetIfIndex() int {
	return e.ifIndex
}

// GetParentIfIndex returns the parentIfIndex for this endpoint.
func (e *Endpoint) GetParentIfIndex() int {
	return e.parentIfIndex
}

// LXCMac returns the LXCMac for this endpoint.
func (e *Endpoint) LXCMac() mac.MAC {
	return e.mac
}

func (e *Endpoint) IsAtHostNS() bool {
	return e.isProperty(PropertyAtHostNS)
}

func (e *Endpoint) IsHost() bool {
	return e.isHost
}

func (e *Endpoint) SkipMasqueradeV4() bool {
	return e.isProperty(PropertySkipMasqueradeV4)
}

func (e *Endpoint) SkipMasqueradeV6() bool {
	return e.isProperty(PropertySkipMasqueradeV6)
}

// SetIsHost is a convenient method to create host endpoints for testing.
func (ep *Endpoint) SetIsHost(isHost bool) {
	ep.isHost = isHost
}

// closeBPFProgramChannel closes the channel that signals whether the endpoint
// has had its BPF program compiled. If the channel is already closed, this is
// a no-op.
func (e *Endpoint) closeBPFProgramChannel() {
	select {
	case <-e.hasBPFProgram:
	default:
		close(e.hasBPFProgram)
	}
}

// waitForProxyCompletions blocks until all proxy changes have been completed.
// Called with buildMutex held.
func (e *Endpoint) waitForProxyCompletions(proxyWaitGroup *completion.WaitGroup) error {
	if proxyWaitGroup == nil {
		return nil
	}

	err := proxyWaitGroup.Context().Err()
	if err != nil {
		return fmt.Errorf("context cancelled before waiting for proxy updates: %w", err)
	}

	start := time.Now()

	e.getLogger().Debug("Waiting for proxy updates to complete...")
	err = proxyWaitGroup.Wait()
	if err != nil {
		return fmt.Errorf("proxy state changes failed: %w", err)
	}
	e.getLogger().Debug("Wait time for proxy updates", logfields.Duration, time.Since(start))

	return nil
}

func createEndpoint(logger *slog.Logger, dnsRulesAPI DNSRulesAPI, epBuildQueue EndpointBuildQueue, loader datapath.Loader, orchestrator datapath.Orchestrator, compilationLock datapath.CompilationLock, bandwidthManager datapath.BandwidthManager, ipTablesManager datapath.IptablesManager, identityManager identitymanager.IDManager, monitorAgent monitoragent.Agent, policyMapFactory policymap.Factory, policyRepo policy.PolicyRepository, namedPortsGetter namedPortsGetter, proxy EndpointProxy, allocator cache.IdentityAllocator, ctMapGC ctmap.GCRunner, kvstoreSyncher *ipcache.IPIdentitySynchronizer, ID uint16, ifName string, wgCfg wgTypes.WireguardConfig, ipsecCfg datapath.IPsecConfig, policyDebugLog io.Writer, lxcMap lxcmap.Map) *Endpoint {
	ep := &Endpoint{
		dnsRulesAPI:        dnsRulesAPI,
		epBuildQueue:       epBuildQueue,
		loader:             loader,
		orchestrator:       orchestrator,
		compilationLock:    compilationLock,
		bandwidthManager:   bandwidthManager,
		ipTablesManager:    ipTablesManager,
		identityManager:    identityManager,
		monitorAgent:       monitorAgent,
		wgConfig:           wgCfg,
		ipsecConfig:        ipsecCfg,
		lxcMap:             lxcMap,
		policyMapFactory:   policyMapFactory,
		policyRepo:         policyRepo,
		namedPortsGetter:   namedPortsGetter,
		ID:                 ID,
		createdAt:          time.Now(),
		proxy:              proxy,
		ifName:             ifName,
		labels:             labels.NewOpLabels(),
		Options:            option.NewIntOptions(&EndpointMutableOptionLibrary),
		DNSRules:           nil,
		DNSRulesV2:         nil,
		DNSHistory:         fqdn.NewDNSCacheWithLimit(option.Config.ToFQDNsMinTTL, option.Config.ToFQDNsMaxIPsPerHost),
		DNSZombies:         fqdn.NewDNSZombieMappings(logger, option.Config.ToFQDNsMaxDeferredConnectionDeletes, option.Config.ToFQDNsMaxIPsPerHost),
		state:              "",
		status:             NewEndpointStatus(),
		hasBPFProgram:      make(chan struct{}),
		desiredPolicy:      policy.NewEndpointPolicy(logger, policyRepo),
		controllers:        controller.NewManager(),
		regenFailedChan:    make(chan struct{}, 1),
		allocator:          allocator,
		logLimiter:         logging.NewLimiter(10*time.Second, 3), // 1 log / 10 secs, burst of 3
		noTrackPort:        0,
		properties:         map[string]any{},
		ctMapGC:            ctMapGC,
		kvstoreSyncher:     kvstoreSyncher,
		policyDebugLog:     policyDebugLog,
		forcePolicyCompute: true,
	}

	ep.initialEnvoyPolicyComputed = make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())
	ep.aliveCancel = cancel
	ep.aliveCtx = ctx

	ep.realizedPolicy = ep.desiredPolicy

	ep.SetDefaultOpts(option.Config.Opts)

	return ep
}

func (e *Endpoint) initDNSHistoryTrigger() {
	if e.dnsHistoryTrigger.Load() != nil {
		// Already initialized, bail out.
		return
	}

	// Note: This can only fail if the trigger func is nil.
	trigger, err := trigger.NewTrigger(trigger.Parameters{
		Name:        "sync_endpoint_header_file",
		MinInterval: 5 * time.Second,
		TriggerFunc: e.syncEndpointHeaderFile,
		ShutdownFunc: func() {
			e.syncEndpointHeaderFile([]string{"Sync Endpoint DNS State on Shutdown"})
		},
	})
	if err != nil {
		e.getLogger().Error(
			"Failed to create the endpoint header file sync trigger",
			logfields.Error, err,
		)
		return
	}
	e.dnsHistoryTrigger.Store(trigger)
}

// CreateIngressEndpoint creates the endpoint corresponding to Cilium Ingress.
func CreateIngressEndpoint(logger *slog.Logger, dnsRulesAPI DNSRulesAPI, epBuildQueue EndpointBuildQueue, loader datapath.Loader, orchestrator datapath.Orchestrator, compilationLock datapath.CompilationLock, bandwidthManager datapath.BandwidthManager, ipTablesManager datapath.IptablesManager, identityManager identitymanager.IDManager, monitorAgent monitoragent.Agent, policyMapFactory policymap.Factory, policyRepo policy.PolicyRepository, namedPortsGetter namedPortsGetter, proxy EndpointProxy, allocator cache.IdentityAllocator, ctMapGC ctmap.GCRunner, kvstoreSyncher *ipcache.IPIdentitySynchronizer, wgCfg wgTypes.WireguardConfig, ipsecCfg datapath.IPsecConfig, policyDebugLog io.Writer, lxcMap lxcmap.Map, ipv4 netip.Addr, ipv6 netip.Addr) (*Endpoint, error) {
	ep := createEndpoint(logger, dnsRulesAPI, epBuildQueue, loader, orchestrator, compilationLock, bandwidthManager, ipTablesManager, identityManager, monitorAgent, policyMapFactory, policyRepo, namedPortsGetter, proxy, allocator, ctMapGC, kvstoreSyncher, 0, "", wgCfg, ipsecCfg, policyDebugLog, lxcMap)
	ep.DatapathConfiguration = NewDatapathConfiguration()

	ep.isIngress = true

	// An ingress endpoint is defined without a veth interface and no bpf
	// programs or maps are created for it. Thus, we will set its properties
	// to not have a bpf policy map nor a bpf datapath.

	// Ingress endpoint is reachable via the host networking namespace
	// Host delivery flag is set in lxcmap
	ep.properties[PropertyAtHostNS] = true

	// Ingress endpoint has no bpf policy maps
	ep.properties[PropertySkipBPFPolicy] = true

	// Ingress endpoint has no bpf programs
	ep.properties[PropertyWithouteBPFDatapath] = true

	ep.IPv4 = ipv4
	ep.IPv6 = ipv6

	ep.setState(StateWaitingForIdentity, "Ingress Endpoint creation")

	return ep, nil
}

// CreateHostEndpoint creates the endpoint corresponding to the host.
func CreateHostEndpoint(logger *slog.Logger, dnsRulesAPI DNSRulesAPI, epBuildQueue EndpointBuildQueue, loader datapath.Loader, orchestrator datapath.Orchestrator, compilationLock datapath.CompilationLock, bandwidthManager datapath.BandwidthManager, ipTablesManager datapath.IptablesManager, identityManager identitymanager.IDManager, monitorAgent monitoragent.Agent, policyMapFactory policymap.Factory, policyRepo policy.PolicyRepository, namedPortsGetter namedPortsGetter, proxy EndpointProxy, allocator cache.IdentityAllocator, ctMapGC ctmap.GCRunner, kvstoreSyncher *ipcache.IPIdentitySynchronizer, wgCfg wgTypes.WireguardConfig, ipsecCfg datapath.IPsecConfig, policyDebugLog io.Writer, lxcMap lxcmap.Map) (*Endpoint, error) {
	iface, err := safenetlink.LinkByName(defaults.HostDevice)
	if err != nil {
		return nil, err
	}

	ep := createEndpoint(logger, dnsRulesAPI, epBuildQueue, loader, orchestrator, compilationLock, bandwidthManager, ipTablesManager, identityManager, monitorAgent, policyMapFactory, policyRepo, namedPortsGetter, proxy, allocator, ctMapGC, kvstoreSyncher, 0, defaults.HostDevice, wgCfg, ipsecCfg, policyDebugLog, lxcMap)
	ep.isHost = true
	ep.mac = mac.MAC(iface.Attrs().HardwareAddr)
	ep.nodeMAC = mac.MAC(iface.Attrs().HardwareAddr)
	ep.ifIndex = iface.Attrs().Index
	ep.DatapathConfiguration = NewDatapathConfiguration()

	ep.setState(StateWaitingForIdentity, "Endpoint creation")

	return ep, nil
}

// GetID returns the endpoint's ID as a 64-bit unsigned integer.
func (e *Endpoint) GetID() uint64 {
	return uint64(e.ID)
}

// GetLabels returns the labels.
func (e *Endpoint) GetLabels() labels.Labels {
	if err := e.rlockAlive(); err != nil {
		return nil
	}
	defer e.runlock()
	if e.SecurityIdentity == nil {
		return labels.Labels{}
	}

	return e.SecurityIdentity.Labels
}

// GetSecurityIdentity returns the security identity of the endpoint.
func (e *Endpoint) GetSecurityIdentity() (*identity.Identity, error) {
	if err := e.rlockAlive(); err != nil {
		return nil, err
	}
	defer e.runlock()
	return e.SecurityIdentity, nil
}

// GetID16 returns the endpoint's ID as a 16-bit unsigned integer.
func (e *Endpoint) GetID16() uint16 {
	return e.ID
}

// HostInterface returns the name of the link-layer interface used for
// communicating with the endpoint from the host (if available).
//
// In some datapath modes, it may return an empty string as there is no unique
// host netns network interface for this endpoint.
func (e *Endpoint) HostInterface() string {
	return e.ifName
}

// GetOpLabels returns the labels as slice
func (e *Endpoint) GetOpLabels() []string {
	e.unconditionalRLock()
	defer e.runlock()
	return e.labels.IdentityLabels().GetModel()
}

// GetOptions returns the datapath configuration options of the endpoint.
func (e *Endpoint) GetOptions() *option.IntOptions {
	return e.Options
}

// GetIPv4Address returns the IPv4 address of the endpoint as a string
func (e *Endpoint) GetIPv4Address() string {
	if !e.IPv4.IsValid() {
		return ""
	}
	// e.IPv4 is assumed to not be an IPv4 mapped IPv6 address, which would be
	// formatted like "::ffff:1.2.3.4"
	return e.IPv4.String()
}

// GetIPv6Address returns the IPv6 address of the endpoint as a string
func (e *Endpoint) GetIPv6Address() string {
	if !e.IPv6.IsValid() {
		return ""
	}
	return e.IPv6.String()
}

// IPv4Address returns the IPv4 address of the endpoint
func (e *Endpoint) IPv4Address() netip.Addr {
	return e.IPv4
}

// IPv6Address returns the IPv6 address of the endpoint
func (e *Endpoint) IPv6Address() netip.Addr {
	return e.IPv6
}

// GetNodeMAC returns the MAC address of the node from this endpoint's perspective.
func (e *Endpoint) GetNodeMAC() mac.MAC {
	return e.nodeMAC
}

// GetVNIID returns the VNI of the endpoint for native-vpc mode.
// Returns 0 if VNI is not set.
// GetVNIID is safe without the endpoint lock: VNIID is written atomically
// (under the lock) because a running endpoint can change its scope
// (MigrateVNIFromPodAnnotation) while unlocked readers such as Hubble and the
// CiliumEndpoint synchronizer read it.
func (e *Endpoint) GetVNIID() uint64 {
	return atomic.LoadUint64(&e.VNIID)
}

// MaxVNI is the upper bound for native-vpc VNI (Virtual Network Identifier)
// values: the VNI space is 24 bits (VXLAN/Geneve VNI).
// MaxVNI is the upper bound for native-vpc VNI (Virtual Network Identifier)
// values. It is an alias of nativevpc.MaxVNI, which is the single definition
// of the native-vpc annotation semantics.
const MaxVNI = nativevpc.MaxVNI

// legacyVPCLabelSource was used by the initial native-vpc implementation to
// encode the then subnet-scoped VNI as "vpc:vpc=<vni>", which did not name a
// VPC. Remove labels from this source during metadata reconciliation so
// restored endpoints converge to the VNI-scoped label.
const legacyVPCLabelSource = "vpc"

// SyncVNIFromPodAnnotation refreshes the endpoint's native-vpc VNI (VNIID)
// from the pod's tunnel_key annotation
// (option.Config.NativeVPCVNIAnnotation) and returns whether it changed.
//
// Decision table (the annotation is the single source of truth):
//   - annotation absent   -> native scheme (VNIID = 0) **only for an endpoint
//     that has no VNI yet**. This is the normal case for hostNetwork pods and
//     non-OVN (e.g. vlan) subnets, which are never part of an overlay VPC.
//     kube-ovn guarantees that every non-hostNetwork OVN pod carries a
//     non-zero tunnel_key before CNI ADD, so an absent annotation on an OVN
//     pod only occurs for legacy pods that predate the kube-ovn backfill, for
//     a stale pod object, or for an operator/kube-ovn error.
//   - annotation present, valid (> 0, <= MaxVNI) -> VNIID = the value.
//   - annotation present, 0 or unparsable/out-of-range -> ERROR.
//
// A non-zero VNI is never downgraded to 0 by a missing or broken annotation:
// dropping the VNI would move the endpoint into the shared plain-IP scope,
// where it collides with the same IP in another VPC and gets a foreign
// identity - the exact failure this mode prevents. Keeping the last known VNI
// is the fail-closed direction (at worst the endpoint stays isolated), and the
// condition is reported as an error. A valid key that names another scope
// moves the endpoint only before it is exposed (restore,
// SyncVNIFromPodAnnotationBeforeExpose); an exposed endpoint moves through
// MigrateVNIFromPodAnnotation.
//
// Fallback strategy: if a running pod is ever missing its tunnel_key
// annotation, restart kube-ovn-controller first (its init flow backfills the
// tunnel_key annotations, see InitIPAM/enqueuePodTunnelKeyRepair in
// kube-ovn), then restart cilium. The restart re-runs this sync and
// re-flushes the resources tied to the tunnel_key+IP pair on all three
// planes:
//   - control plane: the VNI identity label (metadataResolver re-injects
//     it) and the endpoint identifier index (validateEndpoint syncs VNIID
//     before expose);
//   - cache plane: the local ipcache registration via the identity sync
//     (runIPIdentitySync reads VNIID fresh on every run) and the pod watcher's
//     VNI-scoped entries (podVNI re-reads the annotation on pod updates);
//   - forwarding plane: endpoint reload rewrites the per-endpoint
//     CONFIG(native_vpc_vni) value in bpf_lxc and the ipcache listener writes
//     cilium_ipcache_vni entries.
func (e *Endpoint) SyncVNIFromPodAnnotation(pod *slim_corev1.Pod) bool {
	return e.syncVNIFromPodAnnotation(pod, false)
}

// SyncVNIFromPodAnnotationBeforeExpose is SyncVNIFromPodAnnotation for an
// endpoint that is not exposed to the endpointmanager yet (restore). It may
// also move the endpoint between two scopes (N -> M), e.g. after kube-ovn
// switched the key from the subnet to the VPC while the agent was down: the
// endpointmanager identifiers are built on expose, and everything else that
// derives from the VNI is derived afterwards (identity label and identity in
// metadataResolver, ipcache via the identity sync - which also removes the
// entry of the previous scope - CiliumEndpoint annotation, datapath config).
func (e *Endpoint) SyncVNIFromPodAnnotationBeforeExpose(pod *slim_corev1.Pod) bool {
	return e.syncVNIFromPodAnnotation(pod, true)
}

func (e *Endpoint) syncVNIFromPodAnnotation(pod *slim_corev1.Pod, beforeExpose bool) bool {
	var (
		parsed uint64
		valid  bool
		broken bool // annotation present but 0 / unparsable / out of range
		// hostNetwork is an immutable, structural "not in any VPC" signal, as
		// opposed to an annotation that can transiently disappear. It comes
		// from the shared decision table, never from a second reading of the
		// pod here.
		hostNetwork bool
		parseErr    error
	)
	// The endpoint's own address selects the kube-ovn provider that owns it:
	// a pod with multus attachments carries one tunnel_key annotation per
	// interface, and this endpoint is only in the VPC of its own interface.
	vni, res, err := nativevpc.VNIFromPodForIP(pod, e.AddressForVNILookup())
	switch res {
	case nativevpc.Disabled:
		return false
	case nativevpc.Valid:
		parsed, valid = vni, true
	case nativevpc.Invalid:
		broken, parseErr = true, err
	case nativevpc.HostNetwork:
		hostNetwork = true
	}

	if broken {
		e.getLogger().Error(
			"Invalid tunnel_key annotation on native-vpc pod (violates the kube-ovn guarantee: only a non-zero key is ever written)",
			logfields.Error, parseErr,
			logfields.K8sPodName, pod.Namespace+"/"+pod.Name,
			logfields.Annotation, pod.Annotations[option.Config.NativeVPCVNIAnnotation],
		)
	}

	e.unconditionalLock()
	defer e.unlock()

	// Decision table: absent -> native (0); present+valid -> parsed;
	// present+broken -> keep the current scope with the error logged above.
	newVNI := uint64(0)
	if valid {
		newVNI = parsed
	}

	// Never downgrade a VPC endpoint into the shared plain-IP scope because the
	// annotation is missing or broken: that would merge it with the same IP in
	// another VPC. Keep the last known VNI and report. A hostNetwork pod is the
	// one authoritative "no VPC" signal and may reset the scope.
	if newVNI == 0 && e.VNIID != 0 && !hostNetwork {
		e.getLogger().Error(
			"Native-vpc pod has no usable tunnel_key annotation; keeping the last known VNI to preserve VPC isolation",
			logfields.VNIID, e.VNIID,
			logfields.K8sPodName, e.GetK8sNamespaceAndPodName(),
		)
		return false
	}

	// VNI is an identity/datapath dimension. Once an endpoint is ready, changing
	// it here without coordinating endpointmanager references, ipcache/kvstore,
	// policy regeneration, and the loaded BPF configuration would leave a
	// split-brain identity chain. A ready endpoint moves only through
	// MigrateVNIFromPodAnnotation, which the pod watcher calls together with the
	// endpointmanager reference update.
	if e.getState() == StateReady {
		if e.VNIID != newVNI {
			e.getLogger().Warn("Ignoring native-vpc VNI drift on ready endpoint in metadata resolution; the pod watcher migrates it",
				logfields.VNIID, e.VNIID,
				logfields.K8sPodName, e.GetK8sNamespaceAndPodName())
		}
		return false
	}

	// Taking a scope for the first time (0 -> N) is the kube-ovn backfill this
	// re-read exists for: nothing derives from a scope that does not exist
	// yet. Moving between two scopes (N -> M) is only done before the endpoint
	// is exposed (see SyncVNIFromPodAnnotationBeforeExpose). A created endpoint
	// is exposed before its metadata is resolved, and its endpointmanager
	// references would keep the old scope; a running endpoint moves through
	// MigrateVNIFromPodAnnotation, which the pod watcher calls together with
	// the reference update. A hostNetwork pod is exempt: it is a structural
	// signal, not an annotation that drifted.
	if !beforeExpose && !hostNetwork && e.VNIID != 0 && newVNI != e.VNIID {
		e.getLogger().Warn("Ignoring native-vpc VNI change in metadata resolution; the pod watcher migrates the endpoint",
			logfields.VNIID, e.VNIID,
			logfields.K8sPodName, e.GetK8sNamespaceAndPodName())
		return false
	}
	if e.VNIID != newVNI {
		if e.VNIID != 0 && newVNI != 0 {
			e.getLogger().Info("Native-vpc VNI changed before the endpoint is exposed",
				logfields.VNIID, newVNI,
				logfields.OldVNIID, e.VNIID,
				logfields.K8sPodName, e.GetK8sNamespaceAndPodName())
			// The identity sync of the new scope removes the entry the
			// previous agent wrote under this one (kvstore).
			e.restoredFromVNI = e.VNIID
			// The restored identity is allocated from these labels before
			// the metadata resolver runs (RegenerateAfterRestore): the
			// label must name the new scope already, or the entry of the new
			// scope is published with the identity of the old one.
			e.replaceIdentityLabels(labels.LabelSourceVNI, vniIdentityLabels(newVNI))
		}
		atomic.StoreUint64(&e.VNIID, newVNI)
		return true
	}
	return false
}

// vniIdentityLabels returns the native-vpc identity label of a VNI scope.
func vniIdentityLabels(vni uint64) labels.Labels {
	return labels.Labels{
		labels.VNIKey: labels.NewLabel(labels.VNIKey, strconv.FormatUint(vni, 10), labels.LabelSourceVNI),
	}
}

// interfaceIdentityLabels returns the native-vpc identity label of an
// interface. The value is the container-facing interface name supplied by the
// CNI plugin (CNI_IFNAME), so it is available while the plugin runs and does
// not depend on multus' post-delegate network-status annotation.
func interfaceIdentityLabels(ifName string) labels.Labels {
	if ifName == "" {
		return nil
	}
	return labels.Labels{
		labels.InterfaceKey: labels.NewLabel(labels.InterfaceKey, ifName, labels.LabelSourceInterface),
	}
}

// isNativeVPCOwnedIdentityKey reports whether key belongs to an identity
// dimension owned by native-vpc mode.
func isNativeVPCOwnedIdentityKey(key string) bool {
	return key == labels.VNIKey || key == labels.InterfaceKey || strings.HasPrefix(key, labels.SGKeyPrefix)
}

// cleanNativeVPCOwnedLabelConflicts removes Cilium-owned native-vpc keys from
// Custom, drops OrchestrationIdentity entries that carry the wrong source, and
// clears Disabled tombstones for owned keys. ReplaceIdentityLabels never
// deletes Custom labels and refuses to replace a label with a different source,
// so a key added while native-vpc was disabled would otherwise survive
// enablement and keep contributing to the endpoint identity.
func (e *Endpoint) cleanNativeVPCOwnedLabelConflicts() bool {
	changed := false
	for key := range e.labels.Custom {
		if isNativeVPCOwnedIdentityKey(key) {
			delete(e.labels.Custom, key)
			changed = true
		}
	}
	for key, lbl := range e.labels.OrchestrationIdentity {
		if key == labels.VNIKey && lbl.Source != labels.LabelSourceVNI {
			delete(e.labels.OrchestrationIdentity, key)
			changed = true
		} else if key == labels.InterfaceKey && lbl.Source != labels.LabelSourceInterface {
			delete(e.labels.OrchestrationIdentity, key)
			changed = true
		} else if strings.HasPrefix(key, labels.SGKeyPrefix) && lbl.Source != labels.LabelSourceSG {
			delete(e.labels.OrchestrationIdentity, key)
			changed = true
		}
	}
	for key := range e.labels.Disabled {
		if isNativeVPCOwnedIdentityKey(key) {
			delete(e.labels.Disabled, key)
		}
	}
	return changed
}

// nativeVPCSGIdentityLabelsLocked returns the endpoint's current SG-source
// identity labels. Must be called with e.mutex locked.
func (e *Endpoint) nativeVPCSGIdentityLabelsLocked() labels.Labels {
	sgLabels := labels.Labels{}
	for key, lbl := range e.labels.OrchestrationIdentity {
		if lbl.Source == labels.LabelSourceSG {
			sgLabels[key] = lbl
		}
	}
	return sgLabels
}

// syncInterfaceIdentityLabelLocked reconciles the endpoint's native-vpc
// interface identity label with its immutable container interface name. The
// label is Cilium-owned: a Pod label with the same key cannot reach the
// endpoint (RemoveCiliumLabels strips it), and this method also clears a
// conflicting orchestration entry or disabled tombstone so the CNI-provided
// value always wins.
//
// Must be called with e.mutex locked. It returns the identity revision when
// the label changed (0 otherwise) and the label set that was applied, if any.
func (e *Endpoint) syncInterfaceIdentityLabelLocked() (int, labels.Labels) {
	conflictsChanged := false
	if option.Config.EnableNativeVPC {
		conflictsChanged = e.cleanNativeVPCOwnedLabelConflicts()
	}
	if !option.Config.EnableNativeVPC || e.containerIfName == "" {
		rev := e.replaceIdentityLabels(labels.LabelSourceInterface, labels.Labels{})
		if conflictsChanged && rev == 0 {
			e.identityRevision++
			rev = e.identityRevision
		}
		return rev, nil
	}

	ifLabels := interfaceIdentityLabels(e.containerIfName)
	if e.labels.OrchestrationIdentity == nil {
		e.labels.OrchestrationIdentity = labels.Labels{}
	}
	delete(e.labels.Disabled, labels.InterfaceKey)

	rev := e.replaceIdentityLabels(labels.LabelSourceInterface, ifLabels)
	if conflictsChanged && rev == 0 {
		e.identityRevision++
		rev = e.identityRevision
	}
	return rev, ifLabels
}

// syncSecurityGroupLabelsLocked replaces the endpoint's SG identity labels.
// The SG label key prefix is Cilium-owned, so a conflicting Pod/API label with
// the same prefix or a disabled tombstone is cleared first and cannot mask the
// SG membership derived from the Pod annotation.
//
// Must be called with e.mutex locked. sgLabels must be non-nil; an empty map
// removes all SG labels.
func (e *Endpoint) syncSecurityGroupLabelsLocked(sgLabels labels.Labels) int {
	if sgLabels == nil {
		sgLabels = labels.Labels{}
	}
	if e.labels.OrchestrationIdentity == nil {
		e.labels.OrchestrationIdentity = labels.Labels{}
	}
	identityChanged := false
	if option.Config.EnableNativeVPC {
		identityChanged = e.cleanNativeVPCOwnedLabelConflicts()
	}
	for key, lbl := range e.labels.OrchestrationIdentity {
		if strings.HasPrefix(key, labels.SGKeyPrefix) && lbl.Source != labels.LabelSourceSG {
			delete(e.labels.OrchestrationIdentity, key)
			identityChanged = true
		}
	}
	for key := range e.labels.Disabled {
		if strings.HasPrefix(key, labels.SGKeyPrefix) {
			delete(e.labels.Disabled, key)
		}
	}
	rev := e.replaceIdentityLabels(labels.LabelSourceSG, sgLabels)
	if identityChanged && rev == 0 {
		e.identityRevision++
		rev = e.identityRevision
	}
	if rev != 0 {
		e.nativeVPCSGRevision++
	}
	return rev
}

func (e *Endpoint) getNativeVPCSGRevision() uint64 {
	e.unconditionalRLock()
	defer e.runlock()
	return e.nativeVPCSGRevision
}

func (e *Endpoint) getPodAndNativeVPCSGRevision() (*slim_corev1.Pod, uint64) {
	e.unconditionalLock()
	defer e.unlock()
	return e.pod.Load(), e.nativeVPCSGRevision
}

// applyNativeVPCMetadataLabelsLocked reconciles the SG labels parsed from the
// Pod metadata snapshot fetched by metadataResolver. If a newer SG update
// (for example from the Pod watcher) landed since startSGRevision, the fetched
// snapshot must not overwrite it. It returns whether the fetched labels were
// applied, the SG labels currently on the endpoint, and whether any identity
// label changed. Must be called with e.mutex locked.
func (e *Endpoint) applyNativeVPCMetadataLabelsLocked(sgLabels labels.Labels, sgErr error, startSGRevision uint64) (bool, labels.Labels, bool) {
	changed := e.cleanNativeVPCOwnedLabelConflicts()
	if sgErr == nil && e.nativeVPCSGRevision == startSGRevision {
		if rev := e.syncSecurityGroupLabelsLocked(sgLabels); rev != 0 {
			changed = true
		}
		return true, sgLabels, changed
	}
	return false, e.nativeVPCSGIdentityLabelsLocked(), changed
}

// UpdateSecurityGroupIdentityLabels replaces the endpoint's SG identity labels
// and starts identity resolution when the set changed. It is used after a Pod
// annotation update by the Pod watcher.
func (e *Endpoint) UpdateSecurityGroupIdentityLabels(sgLabels labels.Labels) bool {
	if err := e.lockAlive(); err != nil {
		return false
	}
	rev := e.syncSecurityGroupLabelsLocked(sgLabels)
	e.unlock()
	if rev == 0 {
		return false
	}
	return e.runIdentityResolver(e.aliveCtx, false, 0)
}

// SyncSecurityGroupLabelsFromPod refreshes the endpoint's native-vpc security
// group identity labels from the Pod annotation for its container interface.
// A malformed annotation leaves the previous labels untouched (fail closed);
// disabling native-vpc removes any labels restored from an earlier run.
func (e *Endpoint) syncSecurityGroupLabelsFromPodAtRevision(pod *slim_corev1.Pod, revision uint64) bool {
	sgLabels := labels.Labels{}
	if option.Config.EnableNativeVPC {
		var err error
		sgLabels, _, err = nativevpc.SecurityGroupIdentityLabelsFromPod(pod, e.containerIfName)
		if err != nil {
			e.getLogger().Error(
				"Invalid native-vpc security group annotation; keeping the last known security group labels",
				logfields.Error, err,
				logfields.K8sPodName, e.GetK8sNamespaceAndPodName(),
			)
			return false
		}
	}

	e.unconditionalLock()
	if e.nativeVPCSGRevision != revision {
		e.unlock()
		return false
	}
	changed := e.syncSecurityGroupLabelsLocked(sgLabels) != 0
	e.unlock()
	return changed
}

// SyncSecurityGroupLabelsFromPod refreshes the endpoint's native-vpc security
// group identity labels from the Pod annotation.
func (e *Endpoint) SyncSecurityGroupLabelsFromPod(pod *slim_corev1.Pod) bool {
	return e.syncSecurityGroupLabelsFromPodAtRevision(pod, e.getNativeVPCSGRevision())
}

// MigrateVNIFromPodAnnotation moves an exposed endpoint to the scope its pod's
// tunnel_key annotation now names and reports whether it did. It is the
// runtime counterpart of the restore-time re-read in SyncVNIFromPodAnnotation,
// used when kube-ovn rewrites the key of a running pod (for example when the
// key moves from the subnet to the VPC). Only a valid non-zero key different
// from the current one moves the endpoint: a missing or broken annotation
// never moves it into the shared plain-IP scope.
//
// The VNI and its identity label change together under the endpoint lock, and
// identity resolution follows (as in ModifyIdentityLabels). The new identity
// re-runs the ipcache identity sync, which writes the entry of the new scope
// and removes the one of the old scope, and regenerates the datapath with the new
// CONFIG(native_vpc_vni); the CiliumEndpoint annotation follows via the
// synchronizer. The caller must refresh the endpointmanager references,
// which are keyed by (VNI, IP).
func (e *Endpoint) MigrateVNIFromPodAnnotation(pod *slim_corev1.Pod) bool {
	vni, res, _ := nativevpc.VNIFromPodForIP(pod, e.AddressForVNILookup())
	if res != nativevpc.Valid || vni == e.GetVNIID() {
		return false
	}
	if err := e.lockAlive(); err != nil {
		return false
	}
	oldVNI, moved := e.migrateVNILocked(vni)
	e.unlock()
	if !moved {
		return false
	}

	e.getLogger().Info("Native-vpc VNI changed on a running endpoint",
		logfields.VNIID, vni,
		logfields.OldVNIID, oldVNI,
		logfields.K8sPodName, e.GetK8sNamespaceAndPodName())
	e.runIdentityResolver(context.Background(), false, 0)
	return true
}

// migrateVNILocked moves the endpoint to a valid non-zero VNI and its identity
// label, and marks the identity for re-resolution. It must be called with
// e.mutex held; the caller runs the identity resolver.
func (e *Endpoint) migrateVNILocked(vni uint64) (oldVNI uint64, moved bool) {
	oldVNI = e.VNIID
	if vni == 0 || vni == oldVNI {
		return oldVNI, false
	}
	atomic.StoreUint64(&e.VNIID, vni)
	e.replaceIdentityLabels(labels.LabelSourceVNI, vniIdentityLabels(vni))
	e.setState(StateWaitingForIdentity, "Triggering identity resolution due to native-vpc VNI change")
	e.identityRevision++
	return oldVNI, true
}

// StringID returns the endpoint's ID in a string.
func (e *Endpoint) StringID() string {
	return strconv.Itoa(int(e.ID))
}

// GetIdentity returns the numeric security identity of the endpoint
func (e *Endpoint) GetIdentity() identity.NumericIdentity {
	e.unconditionalRLock()
	defer e.runlock()

	return e.getIdentity()
}

// GetEndpointNetNsCookie returns the endpoint's netns cookie.
func (e *Endpoint) GetEndpointNetNsCookie() uint64 {
	return e.NetNsCookie
}

func (e *Endpoint) getIdentity() identity.NumericIdentity {
	if e.SecurityIdentity != nil {
		return e.SecurityIdentity.ID
	}

	return identity.InvalidIdentity
}

// Allows is only used for unit testing
func (e *Endpoint) Allows(id identity.NumericIdentity) bool {
	e.unconditionalRLock()
	defer e.runlock()

	keyToLookup := policy.IngressKey().WithIdentity(id)

	v, ok := e.desiredPolicy.Get(keyToLookup)
	return ok && !v.IsDeny()
}

// String returns endpoint on a JSON format.
func (e *Endpoint) String() string {
	e.unconditionalRLock()
	defer e.runlock()
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// optionChanged is a callback used with pkg/option to apply the options to an
// endpoint.  Not used for anything at the moment.
func optionChanged(key string, value option.OptionSetting, data any) {
}

// applyOptsLocked applies the given options to the endpoint's options and
// returns true if there were any options changed.
func (e *Endpoint) applyOptsLocked(opts option.OptionMap) bool {
	changed := e.Options.ApplyValidated(opts, optionChanged, e) > 0
	_, exists := opts[option.Debug]
	if exists && changed {
		e.UpdateLogger(nil)
	}
	return changed
}

// ApplyOpts tries to lock endpoint, applies the given options to the
// endpoint's options and returns true if there were any options changed.
func (e *Endpoint) ApplyOpts(opts option.OptionMap) (bool, error) {
	if err := e.lockAlive(); err != nil {
		return false, err
	}
	defer e.unlock()
	changed := e.applyOptsLocked(opts)
	return changed, nil
}

// forcePolicyComputation ensures that upon the next policy calculation for this
// Endpoint, that no short-circuiting of said operation occurs.
func (e *Endpoint) forcePolicyComputation() {
	e.forcePolicyCompute = true
}

// SetDefaultOpts configures all options for the endpoint, getting the values from 'opts'.
func (e *Endpoint) SetDefaultOpts(opts *option.IntOptions) {
	if opts != nil {
		for k := range EndpointMutableOptionLibrary {
			e.Options.SetValidated(k, opts.GetValue(k))
		}
	}
	e.UpdateLogger(nil)
}

// base64 returns the endpoint in a base64 format.
func (e *Endpoint) base64() (string, error) {
	jsonBytes, err := e.MarshalJSON()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(jsonBytes), nil
}

// FilterEPDir returns a list of directories' names that possible belong to an endpoint.
func FilterEPDir(dirFiles []os.DirEntry) []string {
	eptsID := []string{}
	for _, file := range dirFiles {
		if file.IsDir() {
			_, err := strconv.ParseUint(file.Name(), 10, 16)
			if err == nil || strings.HasSuffix(file.Name(), nextDirectorySuffix) || strings.HasSuffix(file.Name(), nextFailedDirectorySuffix) {
				eptsID = append(eptsID, file.Name())
			}
		}
	}
	return eptsID
}

// ParseEndpoint parses the JSON representation of an endpoint.
//
// Note that the parse'd endpoint's identity is only partially restored. The
// caller must call `SetIdentity()` to make the returned endpoint's identity useful.
func ParseEndpoint(logger *slog.Logger, dnsRulesAPI DNSRulesAPI, epBuildQueue EndpointBuildQueue, loader datapath.Loader, orchestrator datapath.Orchestrator, compilationLock datapath.CompilationLock, bandwidthManager datapath.BandwidthManager, ipTablesManager datapath.IptablesManager, identityManager identitymanager.IDManager, monitorAgent monitoragent.Agent, policyMapFactory policymap.Factory, policyRepo policy.PolicyRepository, namedPortsGetter namedPortsGetter, proxy EndpointProxy, allocator cache.IdentityAllocator, ctMapGC ctmap.GCRunner, kvstoreSyncher *ipcache.IPIdentitySynchronizer, epJSON []byte, wgCfg wgTypes.WireguardConfig, ipsecCfg datapath.IPsecConfig, lxcMap lxcmap.Map) (*Endpoint, error) {
	ep := Endpoint{
		dnsRulesAPI:      dnsRulesAPI,
		epBuildQueue:     epBuildQueue,
		loader:           loader,
		orchestrator:     orchestrator,
		compilationLock:  compilationLock,
		bandwidthManager: bandwidthManager,
		ipTablesManager:  ipTablesManager,
		identityManager:  identityManager,
		monitorAgent:     monitorAgent,
		wgConfig:         wgCfg,
		ipsecConfig:      ipsecCfg,
		lxcMap:           lxcMap,
		policyMapFactory: policyMapFactory,
		namedPortsGetter: namedPortsGetter,
		policyRepo:       policyRepo,
		proxy:            proxy,
		allocator:        allocator,
		ctMapGC:          ctMapGC,
		kvstoreSyncher:   kvstoreSyncher,
	}

	if err := ep.UnmarshalJSON(epJSON); err != nil {
		return nil, fmt.Errorf("failed to parse restored endpoint: %w", err)
	}

	// Set default options, unsupported options were already dropped by
	// ep.Options.UnmarshalJSON
	ep.SetDefaultOpts(nil)

	// Initialize fields to values which are non-nil that are not serialized.
	ep.hasBPFProgram = make(chan struct{})
	ep.desiredPolicy = policy.NewEndpointPolicy(logger, policyRepo)
	ep.realizedPolicy = ep.desiredPolicy
	ep.forcePolicyCompute = true
	ep.controllers = controller.NewManager()
	ep.regenFailedChan = make(chan struct{}, 1)

	ep.aliveCtx, ep.aliveCancel = context.WithCancel(context.Background())

	// If host label is present, it's the host endpoint.
	ep.isHost = ep.HasLabels(labels.LabelHost)
	// If Ingress label is present, it's the Ingress endpoint.
	ep.isIngress = ep.HasLabels(labels.LabelIngress)

	if ep.isHost || ep.isIngress {
		// Overwrite datapath configuration with the current agent configuration.
		ep.DatapathConfiguration = NewDatapathConfiguration()
	}

	// We need to check for nil in Status, CurrentStatuses and Log, since in
	// some use cases, status will be not nil and Cilium will eventually
	// error/panic if CurrentStatus or Log are not initialized correctly.
	// Reference issue GH-2477
	if ep.status == nil || ep.status.CurrentStatuses == nil || ep.status.Log == nil {
		ep.status = NewEndpointStatus()
	}

	// Make sure the endpoint has an identity, using the 'init' identity if none.
	if ep.SecurityIdentity == nil {
		ep.SecurityIdentity = identity.LookupReservedIdentity(identity.ReservedIdentityInit)
	}
	ep.SecurityIdentity.Sanitize()

	ep.UpdateLogger(nil)

	ep.setState(StateRestoring, "Endpoint restoring")

	return &ep, nil
}

// NewDatapathConfiguration return the default endpoint datapath configuration
// based on whether per-endpoint routes are enabled.
func NewDatapathConfiguration() models.EndpointDatapathConfiguration {
	config := models.EndpointDatapathConfiguration{}
	if option.Config.EnableEndpointRoutes {
		// Indicate to insert a per endpoint route instead of routing
		// via cilium_host interface
		config.InstallEndpointRoute = true

		// Since routing occurs via endpoint interface directly, BPF
		// program is needed on that device at egress as BPF program on
		// cilium_host interface is bypassed
		config.RequireEgressProg = true

		// Delegate routing to the Linux stack rather than tail-calling
		// between BPF programs.
		disabled := false
		config.RequireRouting = &disabled
	}
	return config
}

func (e *Endpoint) LogStatus(typ StatusType, code StatusCode, msg string) {
	e.unconditionalLock()
	defer e.unlock()
	// FIXME GH2323 instead of a mutex we could use a channel to send the status
	// log message to a single writer?
	e.logStatusLocked(typ, code, msg)
}

func (e *Endpoint) LogStatusOK(typ StatusType, msg string) {
	e.LogStatus(typ, OK, msg)
}

// LogStatusOKLocked will log an OK message of the given status type with the
// given msg string.
// Must be called with endpoint.mutex RLock()ed.
func (e *Endpoint) LogStatusOKLocked(typ StatusType, msg string) {
	e.logStatusLocked(typ, OK, msg)
}

// logStatusLocked logs a status message.
// Must be called with endpoint.mutex RLock()ed.
func (e *Endpoint) logStatusLocked(typ StatusType, code StatusCode, msg string) {
	e.status.indexMU.Lock()
	defer e.status.indexMU.Unlock()
	sts := &statusLogMsg{
		Status: Status{
			Code:  code,
			Msg:   msg,
			Type:  typ,
			State: string(e.state),
		},
		Timestamp: time.Now().UTC(),
	}
	e.status.addStatusLog(sts)

	e.getLogger().Debug(
		msg,
		logfields.Code, sts.Status.Code,
		logfields.Type, sts.Status.Type,
		logfields.EndpointState, sts.Status.State,
		logfields.PolicyRevision, e.policyRevision,
	)
}

type UpdateValidationError struct {
	msg string
}

func (e UpdateValidationError) Error() string { return e.msg }

type UpdateCompilationError struct {
	msg string
}

func (e UpdateCompilationError) Error() string { return e.msg }

// UpdateStateChangeError is an error that indicates that updating the state
// of an endpoint was unsuccessful.
// Implements error interface.
type UpdateStateChangeError struct {
	msg string
}

func (e UpdateStateChangeError) Error() string { return e.msg }

// Update modifies the endpoint options and *always* tries to regenerate the
// endpoint's program. Returns an error if the provided options are not valid,
// if there was an issue triggering policy updates for the given endpoint,
// or if endpoint regeneration was unable to be triggered. Note that the
// LabelConfiguration in the EndpointConfigurationSpec is *not* consumed here.
func (e *Endpoint) Update(cfg *models.EndpointConfigurationSpec) error {
	om, err := EndpointMutableOptionLibrary.ValidateConfigurationMap(cfg.Options)
	if err != nil {
		return UpdateValidationError{err.Error()}
	}

	if err := e.lockAlive(); err != nil {
		return err
	}

	e.getLogger().Debug("updating endpoint configuration options", logfields.Config, cfg)

	// CurrentStatus will be not OK when we have an uncleared error in BPF,
	// policy or Other. We should keep trying to regenerate in the hopes of
	// succeeding.
	// Note: This "retry" behaviour is better suited to a controller, and can be
	// moved there once we have an endpoint regeneration controller.
	regenCtx := &regeneration.ExternalRegenerationMetadata{
		Reason:            "endpoint was updated via API",
		RegenerationLevel: regeneration.RegenerateWithoutDatapath,
	}

	// Only regenerate if necessary.
	if cfg.Options == nil || e.updateAndOverrideEndpointOptions(om) || e.status.CurrentStatus() != OK {
		regenCtx.RegenerationLevel = regeneration.RegenerateWithDatapath

		e.getLogger().Debug("need to regenerate endpoint; checking state before" +
			" attempting to regenerate")

		// TODO / FIXME: GH-3281: need ways to queue up regenerations per-endpoint.

		// Default timeout for PATCH /endpoint/{id}/config is 60 seconds, so put
		// timeout in this function a bit below that timeout. If the timeout
		// for clients in API is below this value, they will get a message containing
		// "context deadline exceeded".
		timeout := time.After(EndpointGenerationTimeout)

		// Check for endpoint state every second.
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		e.unlock()
		for {
			select {
			case <-ticker.C:
				regen, err := e.SetRegenerateStateIfAlive(regenCtx)
				if err != nil {
					return err
				}
				if regen {
					e.Regenerate(regenCtx)
					return nil
				}
			case <-timeout:
				e.getLogger().Warn(
					"timed out waiting for endpoint state to change",
				)
				return UpdateStateChangeError{fmt.Sprintf("unable to regenerate endpoint program because state transition to %s was unsuccessful; check `cilium endpoint log %d` for more information", StateWaitingToRegenerate, e.ID)}
			}
		}

	}

	e.unlock()
	return nil
}

// HasLabels returns whether endpoint e contains all labels l. Will return 'false'
// if any label in l is not in the endpoint's labels.
func (e *Endpoint) HasLabels(l labels.Labels) bool {
	e.unconditionalRLock()
	defer e.runlock()

	return e.hasLabelsRLocked(l)
}

// hasLabelsRLocked returns whether endpoint e contains all labels l. Will
// return 'false' if any label in l is not in the endpoint's labels.
// e.mutex must be RLock()ed.
func (e *Endpoint) hasLabelsRLocked(l labels.Labels) bool {
	allEpLabels := e.labels.AllLabels()

	for _, v := range l {
		found := false
		for _, j := range allEpLabels {
			if j.Equals(&v) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	return true
}

// replaceInformationLabels replaces the information labels of the endpoint that
// match the respective 'sourceFilter', if 'sourceFilter' is 'LabelSourceAny'
// then all labels are replaced.
// Passing a nil set of labels will not perform any action.
// Must be called with e.mutex.Lock().
func (e *Endpoint) replaceInformationLabels(sourceFilter string, l labels.Labels) {
	if l == nil {
		return
	}
	e.labels.ReplaceInformationLabels(sourceFilter, l, e.getLogger())
}

// replaceIdentityLabels replaces the identity labels of the endpoint for the
// given 'sourceFilter', if 'sourceFilter' is 'LabelSourceAny' then all labels
// are replaced.
// If a net changed occurred, the identityRevision is bumped and returned,
// otherwise 0 is returned.
// Passing a nil set of labels will not perform any action and will return the
// current endpoint's identityRevision.
// Must be called with e.mutex.Lock().
func (e *Endpoint) replaceIdentityLabels(sourceFilter string, l labels.Labels) int {
	if l == nil {
		return e.identityRevision
	}

	changed := e.labels.ReplaceIdentityLabels(sourceFilter, l, e.getLogger())
	rev := 0
	if changed {
		e.identityRevision++
		rev = e.identityRevision
	}

	return rev
}

// DeleteConfig is the endpoint deletion configuration
type DeleteConfig struct {
	NoIPRelease       bool
	NoIdentityRelease bool
}

// leaveLocked removes the endpoint's directory from the system. Must be called
// with Endpoint's mutex AND buildMutex locked.
//
// Note: leaveLocked() is called indirectly from endpoint restore logic for
// endpoints which failed to be restored. Any cleanup routine of leaveLocked()
// which depends on kvstore connectivity must be protected by a flag in
// DeleteConfig and the restore logic must opt-out of it.
func (e *Endpoint) leaveLocked(conf DeleteConfig) []error {
	errs := []error{}

	// Remove policy references from shared policy structures
	// Endpoint with desiredPolicy computed can get deleted while queueing for regeneration,
	// must mark the policy as 'Ready' so that Detach does not complain about it.
	e.desiredPolicy.Ready()
	e.desiredPolicy.Detach(e.getLogger())
	// Passing a new map of nil will purge all redirects
	e.removeOldRedirects(nil, e.desiredPolicy.Redirects)

	if e.realizedPolicy != e.desiredPolicy {
		e.realizedPolicy.Detach(e.getLogger())
		// Passing a new map of nil will purge all redirects
		e.removeOldRedirects(nil, e.realizedPolicy.Redirects)
	}

	// Remove restored rules of cleaned endpoint
	e.dnsRulesAPI.RemoveRestoredDNSRules(e.ID)

	if e.policyMap != nil {
		if err := e.policyMap.Close(); err != nil {
			errs = append(errs, fmt.Errorf("unable to close policymap %s: %w", e.policyMap.String(), err))
		}
	}

	if !conf.NoIdentityRelease && e.SecurityIdentity != nil {
		if e.identitySet {
			// Restored endpoint may be created with a reserved identity of 5
			// (init), which is not registered in the identity manager and
			// therefore doesn't need to be removed.
			// If identity was never set, eg. if the endpoint was disconnecting when it was restored
			// we have not yet added its identity - hence we should not remove it.
			if e.SecurityIdentity.ID != identity.ReservedIdentityInit {
				e.identityManager.Remove(e.SecurityIdentity)
			}

			_, err := e.allocator.Release(context.Background(), e.SecurityIdentity, false)
			if err != nil {
				errs = append(errs, fmt.Errorf("unable to release identity: %w", err))
			}
		}
		e.removeNetworkPolicy()
		e.SecurityIdentity = nil
	}

	e.removeDirectories()
	e.controllers.RemoveAll()
	e.cleanPolicySignals()

	if !e.isProperty(PropertyFakeEndpoint) {
		e.scrubIPsInConntrackTableLocked()
	}

	e.setState(StateDisconnected, "Endpoint removed")

	endpointPolicyStatus.Remove(e.ID)
	e.getLogger().Info("Removed endpoint")

	return errs
}

// GetK8sNamespace returns the name of the pod if the endpoint represents a
// Kubernetes pod
func (e *Endpoint) GetK8sNamespace() string {
	// const after creation
	ns := e.K8sNamespace
	return ns
}

// GetK8sUID returns the UID of the pod if the endpoint represents a Kubernetes
// pod.
func (e *Endpoint) GetK8sUID() string {
	// const after creation
	uid := e.K8sUID
	return uid
}

// SetPod sets the pod related to this endpoint.
func (e *Endpoint) SetPod(pod *slim_corev1.Pod) {
	e.pod.Store(pod)
}

// acceptNativeVPCPodSnapshot accepts pod for native-vpc metadata resolution
// unless a newer SG update landed since startRevision. When the watcher already
// applied an update but the fetched snapshot carries the same SG assignment,
// the snapshot is accepted and the watcher's Pod snapshot is preserved;
// otherwise it is rejected as stale so the controller retries.
func (e *Endpoint) acceptNativeVPCPodSnapshot(pod *slim_corev1.Pod, startRevision uint64) bool {
	e.unconditionalLock()
	defer e.unlock()
	if e.nativeVPCSGRevision == startRevision {
		e.pod.Store(pod)
		return true
	}
	current := e.pod.Load()
	return current != nil &&
		!nativevpc.SecurityGroupAnnotationsChanged(current.Annotations, pod.Annotations)
}

// MarkNativeVPCSecurityGroupUpdate records a newer Pod snapshot so an in-flight
// metadata resolver cannot overwrite the watcher's SG assignment.
func (e *Endpoint) MarkNativeVPCSecurityGroupUpdate(pod *slim_corev1.Pod) {
	e.unconditionalLock()
	e.pod.Store(pod)
	e.nativeVPCSGRevision++
	e.unlock()
}

// GetPod retrieves the pod related to this endpoint
func (e *Endpoint) GetPod() *slim_corev1.Pod {
	return e.pod.Load()
}

// CEPOwnerInterface contains the interface of an endpoint owner.
type CEPOwnerInterface interface {
	// IsNil returns true or false if the object is nil.
	IsNil() bool

	// GetAPIVersion returns the API version of the owner.
	GetAPIVersion() string

	// GetKind returns the Kind of the owner.
	GetKind() string

	// GetNamespace returns the namespace where the owner lives.
	GetNamespace() string

	// GetName returns the owners' name.
	GetName() string

	// GetLabels returns the labels of the owner.
	GetLabels() map[string]string

	// GetUID returns the owners' UID.
	GetUID() k8sTypes.UID

	// GetHostIP returns the owners' host IP.
	GetHostIP() string
}

// GetCEPOwner retrieves the cep owner related to this endpoint which will be,
// by default, the pod associated with this endpoint.
func (e *Endpoint) GetCEPOwner() CEPOwnerInterface {
	if cepOwnerInt, ok := e.properties[PropertyCEPOwner]; ok {
		cepOwner, ok := cepOwnerInt.(CEPOwnerInterface)
		if ok {
			return cepOwner
		}
	}

	return e.GetPod()
}

// SetK8sMetadata sets the k8s container ports specified by kubernetes.
// Note that once put in place, the new k8sPorts is never changed,
// so that the map can be used concurrently without keeping locks.
// Can't really error out as that might break backwards compatibility.
func (e *Endpoint) SetK8sMetadata(containerPorts []slim_corev1.ContainerPort) {
	k8sPorts := make(types.NamedPortMap, len(containerPorts))
	for _, cp := range containerPorts {
		if cp.Name == "" {
			continue // silently skip unnamed ports
		}
		err := k8sPorts.AddPort(cp.Name, int(cp.ContainerPort), string(cp.Protocol))
		if err != nil {
			e.getLogger().Warn("Adding named port failed", logfields.Error, err)
			continue
		}
	}
	e.k8sPorts.Store(&k8sPorts)
}

// GetK8sPorts returns the k8sPorts, which must not be modified by the caller
func (e *Endpoint) GetK8sPorts() (k8sPorts types.NamedPortMap) {
	if p := e.k8sPorts.Load(); p != nil {
		k8sPorts = *p
	}
	return k8sPorts
}

// HaveK8sMetadata returns true once hasK8sMetadata was set
func (e *Endpoint) HaveK8sMetadata() (metadataSet bool) {
	p := e.k8sPorts.Load()
	return p != nil
}

// K8sNamespaceAndPodNameIsSet returns true if the namespace and the pod name
// are both set.
func (e *Endpoint) K8sNamespaceAndPodNameIsSet() bool {
	e.unconditionalLock()
	defer e.unlock()
	return e.K8sNamespace != "" && e.K8sPodName != ""
}

// getState returns the endpoint's state
// endpoint.mutex may only be rlockAlive()ed
func (e *Endpoint) getState() State {
	return e.state
}

// GetState returns the endpoint's state
// endpoint.mutex may only be rlockAlive()ed
func (e *Endpoint) GetState() State {
	e.unconditionalRLock()
	defer e.runlock()
	return e.getState()
}

// SetState modifies the endpoint's state. Returns true only if endpoints state
// was changed as requested
func (e *Endpoint) SetState(toState State, reason string) bool {
	e.unconditionalLock()
	defer e.unlock()

	return e.setState(toState, reason)
}

// SetMac modifies the endpoint's mac.
func (e *Endpoint) SetMac(mac mac.MAC) {
	e.unconditionalLock()
	defer e.unlock()
	e.mac = mac
}

// AddressForVNILookup returns the endpoint's own address, used to select the
// kube-ovn provider (primary network or multus attachment) whose tunnel_key
// carries this endpoint's VNI. IPv4 is preferred only because it is the common
// case; both addresses of a dual-stack interface resolve to the same provider.
// Endpoint addresses are const after creation, so this needs no lock.
func (e *Endpoint) AddressForVNILookup() string {
	if ip := e.GetIPv4Address(); ip != "" {
		return ip
	}
	return e.GetIPv6Address()
}

// GetDisableLegacyIdentifiers returns the endpoint's disableLegacyIdentifiers.
func (e *Endpoint) GetDisableLegacyIdentifiers() bool {
	e.unconditionalRLock()
	defer e.runlock()
	return e.disableLegacyIdentifiers
}

func (e *Endpoint) setState(toState State, reason string) bool {
	// Validate the state transition.
	fromState := e.state

	switch fromState { // From state
	case "": // Special case for capturing initial state transitions like
		// nil --> StateWaitingForIdentity, StateRestoring
		switch toState {
		case StateWaitingForIdentity, StateRestoring:
			goto OKState
		}
	case StateWaitingForIdentity:
		switch toState {
		case StateReady, StateDisconnecting, StateInvalid:
			goto OKState
		}
	case StateReady:
		switch toState {
		case StateWaitingForIdentity, StateDisconnecting, StateWaitingToRegenerate, StateRestoring:
			goto OKState
		}
	case StateDisconnecting:
		switch toState {
		case StateDisconnected:
			goto OKState
		}
	case StateDisconnected, StateInvalid:
		// No valid transitions, as disconnected and invalid are terminal
		// states for the endpoint.
	case StateWaitingToRegenerate:
		switch toState {
		// Note that transitions to StateWaitingToRegenerate are not allowed,
		// as callers of this function enqueue regenerations if 'true' is
		// returned. We don't want to return 'true' for the case of
		// transitioning to StateWaitingToRegenerate, as this means that a
		// regeneration is already queued up. Callers would then queue up
		// another unneeded regeneration, which is undesired.
		// Transition to StateWaitingForIdentity is also not allowed as that
		// will break the ensuing regeneration.
		case StateDisconnecting, StateRestoring:
			goto OKState
		// Don't log these state transition being invalid below so that we don't
		// put warnings in the logs for a case which does not result in incorrect
		// behavior.
		case StateWaitingForIdentity, StateWaitingToRegenerate:
			return false
		}
	case StateRegenerating:
		switch toState {
		// Even while the endpoint is regenerating it is
		// possible that further changes require a new
		// build. In this case the endpoint is transitioned
		// from the regenerating state to
		// waiting-for-identity or waiting-to-regenerate state.
		case StateWaitingForIdentity, StateDisconnecting, StateWaitingToRegenerate, StateRestoring:
			goto OKState
		}
	case StateRestoring:
		switch toState {
		case StateDisconnecting, StateRestoring:
			goto OKState
		}
	}
	if toState != fromState {
		_, fileName, fileLine, _ := runtime.Caller(1)
		e.getLogger().Info(
			"Invalid state transition skipped",
			logfields.EndpointStateFrom, fromState,
			logfields.EndpointStateTo, toState,
			logfields.File, fileName,
			logfields.Line, fileLine,
		)
	}
	e.logStatusLocked(Other, Warning, fmt.Sprintf("Skipped invalid state transition to %s due to: %s", toState, reason))
	return false

OKState:
	e.state = toState
	e.logStatusLocked(Other, OK, reason)

	if fromState != "" {
		metrics.EndpointStateCount.
			WithLabelValues(string(fromState)).Dec()
	}

	// Since StateDisconnected and StateInvalid are final states, after which
	// the endpoint is gone or doesn't exist, we should not increment metrics
	// for these states.
	if toState != "" && toState != StateDisconnected && toState != StateInvalid {
		metrics.EndpointStateCount.
			WithLabelValues(string(toState)).Inc()
	}
	return true
}

// BuilderSetStateLocked modifies the endpoint's state
// endpoint.mutex must be Lock()ed
// endpoint buildMutex must be held!
func (e *Endpoint) BuilderSetStateLocked(toState State, reason string) bool {
	// Validate the state transition.
	fromState := e.state
	switch fromState { // From state
	case StateWaitingForIdentity, StateReady, StateDisconnecting, StateDisconnected, StateInvalid:
		// No valid transitions for the builder
	case StateWaitingToRegenerate, StateRestoring:
		switch toState {
		// Builder transitions the endpoint from
		// waiting-to-regenerate state to regenerating state
		// right after acquiring the endpoint lock, and while
		// endpoint's build mutex is held. All changes to
		// cilium and endpoint configuration, policy as well
		// as the existing set of security identities will be
		// reconsidered after this point, i.e., even if some
		// of them are changed regeneration need not be queued
		// if the endpoint is already in waiting-to-regenerate
		// state.
		case StateRegenerating:
			goto OKState
		// Transition to ReadyState is not supported, but is
		// attempted when a regeneration is competed, and another
		// regeneration has been queued in the meanwhile. So this
		// is expected and will not be logged as an error or warning.
		case StateReady:
			return false
		}
	case StateRegenerating:
		switch toState {
		// While still holding the build mutex, the builder
		// tries to transition the endpoint to ready
		// state. But since the endpoint mutex was released
		// for the duration of the bpf generation, it is
		// possible that another build request has been
		// queued. In this case the endpoint has been
		// transitioned to waiting-to-regenerate state
		// already, and the transition to ready state is
		// skipped (but not worth logging for, as this is
		// normal, see above).
		case StateReady:
			goto OKState
		}
	}
	e.logStatusLocked(Other, Warning, fmt.Sprintf("Skipped invalid state transition to %s due to: %s", toState, reason))
	return false

OKState:
	e.state = toState
	e.logStatusLocked(Other, OK, reason)

	if fromState != "" {
		metrics.EndpointStateCount.
			WithLabelValues(string(fromState)).Dec()
	}

	// Since StateDisconnected and StateInvalid are final states, after which
	// the endpoint is gone or doesn't exist, we should not increment metrics
	// for these states.
	if toState != "" && toState != StateDisconnected && toState != StateInvalid {
		metrics.EndpointStateCount.
			WithLabelValues(string(toState)).Inc()
	}
	return true
}

// OnProxyPolicyUpdate is a callback used to update the Endpoint's
// proxyPolicyRevision when the specified revision has been applied in the
// proxy.
func (e *Endpoint) OnProxyPolicyUpdate(revision uint64) {
	// NOTE: unconditionalLock is used here because this callback has no way of reporting an error
	e.unconditionalLock()
	if revision > e.proxyPolicyRevision {
		e.proxyPolicyRevision = revision
	}
	e.unlock()
}

func (e *Endpoint) GetListenerProxyPort(listener string) uint16 {
	return e.proxy.GetListenerProxyPort(listener)
}

// getProxyStatistics gets the ProxyStatistics for the flows with the
// given characteristics, or adds a new one and returns it.
func (e *Endpoint) getProxyStatistics(key string, l7Protocol string, port uint16, ingress bool, redirectPort uint16) *models.ProxyStatistics {
	e.proxyStatisticsMutex.Lock()
	defer e.proxyStatisticsMutex.Unlock()

	if e.proxyStatistics == nil {
		e.proxyStatistics = make(map[string]*models.ProxyStatistics)
	}

	proxyStats, ok := e.proxyStatistics[key]
	if !ok {
		var location string
		if ingress {
			location = models.ProxyStatisticsLocationIngress
		} else {
			location = models.ProxyStatisticsLocationEgress
		}
		proxyStats = &models.ProxyStatistics{
			Location: location,
			Port:     int64(port),
			Protocol: l7Protocol,
			Statistics: &models.RequestResponseStatistics{
				Requests:  &models.MessageForwardingStatistics{},
				Responses: &models.MessageForwardingStatistics{},
			},
		}

		e.proxyStatistics[key] = proxyStats
	}

	proxyStats.AllocatedProxyPort = int64(redirectPort)

	return proxyStats
}

// UpdateProxyStatistics updates the Endpoint's proxy  statistics to account
// for a new observed flow with the given characteristics.
func (e *Endpoint) UpdateProxyStatistics(proxyType, l4Protocol string, port, proxyPort uint16, ingress, request bool, verdict accesslog.FlowVerdict) {
	key := policy.ProxyStatsKey(ingress, l4Protocol, port, proxyPort)

	e.proxyStatisticsMutex.Lock()
	defer e.proxyStatisticsMutex.Unlock()

	proxyStats, ok := e.proxyStatistics[key]
	if !ok {
		e.getLogger().Debug(
			"Proxy stats not found when updating",
			logfields.L4PolicyID, key,
		)

		return
	}

	var stats *models.MessageForwardingStatistics
	if request {
		stats = proxyStats.Statistics.Requests
	} else {
		stats = proxyStats.Statistics.Responses
	}

	stats.Received++
	metrics.ProxyPolicyL7Total.WithLabelValues("received", proxyType).Inc()

	switch verdict {
	case accesslog.VerdictForwarded:
		stats.Forwarded++
		metrics.ProxyPolicyL7Total.WithLabelValues("forwarded", proxyType).Inc()
	case accesslog.VerdictDenied:
		stats.Denied++
		metrics.ProxyPolicyL7Total.WithLabelValues("denied", proxyType).Inc()
	case accesslog.VerdictError:
		stats.Error++
		metrics.ProxyPolicyL7Total.WithLabelValues("parse_errors", proxyType).Inc()
	}
}

// APICanModify determines whether API requests from a user are allowed to
// modify this endpoint.
func APICanModify(e *Endpoint) error {
	if e.IsInit() {
		return nil
	}
	if e.labels.OrchestrationIdentity.IsReserved() {
		return fmt.Errorf("endpoint may not be associated reserved labels")
	}
	return nil
}

// APICanModifyConfig determines whether API requests from users are allowed to
// modify the configuration of the endpoint.
func (e *Endpoint) APICanModifyConfig(n models.ConfigurationMap) error {
	if !e.labels.OrchestrationIdentity.IsReserved() {
		return nil
	}
	for config, val := range n {
		if optionSetting, err := option.NormalizeBool(val); err == nil {
			if e.Options.GetValue(config) == optionSetting {
				// The option won't be changed.
				continue
			}
			if config != option.Debug && config != option.DebugLB &&
				config != option.TraceNotify && config != option.PolicyVerdictNotify &&
				config != option.PolicyAuditMode && config != option.MonitorAggregation &&
				config != option.PolicyTracing {
				return fmt.Errorf("%s cannot be modified for endpoints with reserved labels", config)
			}
		}
	}
	return nil
}

// ApplySourceIPVerificationFromAnnotation applies source IP verification setting
// from pod annotation to this endpoint. Returns true if the option value was actually
// changed (requiring datapath regeneration), false otherwise.
//
// This method handles locking internally for thread safety.
//
// Security model:
// The namespace annotation (DelegateSourceIPVerification) acts as a permission gate.
// Only when the namespace grants permission can pod annotations take effect.
//
// Logic:
//  1. If namespace DelegateSourceIPVerification is not truthy: ignore pod annotation,
//     use global default
//  2. If namespace allows:
//     - Pod annotation is "true"/"1"/"TRUE" etc: disable SIP verification
//     - Pod annotation is "false"/"0"/"FALSE" etc: enable SIP verification
//     - Pod annotation not exists or invalid: use global default
//
// Uses strconv.ParseBool for robust boolean parsing (accepts: 1, t, T, TRUE, true, True,
// 0, f, F, FALSE, false, False). Whitespace is trimmed before parsing.
func (e *Endpoint) ApplySourceIPVerificationFromAnnotation(podAnnotations, nsAnnotations map[string]string) bool {
	// Start with global default setting
	globalSetting := option.Config.Opts.GetValue(option.SourceIPVerification)
	finalSetting := globalSetting

	// Check namespace permission gate first
	nsAllowed := false
	if nsValue, ok := nsAnnotations[annotation.DelegateSourceIPVerification]; ok {
		trimmedNsValue := strings.TrimSpace(nsValue)
		if b, err := strconv.ParseBool(trimmedNsValue); err == nil && b {
			nsAllowed = true
		}
	}

	// Only process pod annotation if namespace allows
	if nsAllowed {
		if value, ok := podAnnotations[annotation.DisableSourceIPVerification]; ok {
			trimmedValue := strings.TrimSpace(value)
			if b, err := strconv.ParseBool(trimmedValue); err == nil {
				if b {
					finalSetting = option.OptionDisabled // Annotation truthy: disable SIP verification
				} else {
					finalSetting = option.OptionEnabled // Annotation falsy: enable SIP verification
				}
			} else if trimmedValue != "" {
				e.getLogger().Warn(
					"Invalid DisableSourceIPVerification annotation value, resetting to global default",
					logfields.Value, value)
			}
		}
	} else if _, ok := podAnnotations[annotation.DisableSourceIPVerification]; ok {
		// Pod has the annotation but namespace doesn't grant permission - log at Debug level
		// to avoid noise in high-frequency reconciliation paths
		e.getLogger().Debug(
			"Pod config.cilium.io/disable-source-ip-verification annotation ignored: namespace does not have config.cilium.io/delegate-source-ip-verification=true")
	}

	e.unconditionalLock()
	defer e.unlock()

	if currentSetting := e.Options.GetValue(option.SourceIPVerification); currentSetting != finalSetting {
		e.Options.SetValidated(option.SourceIPVerification, finalSetting)
		return true
	}
	return false
}

// setNativeVPCInitLabels marks the endpoint with reserved:init while keeping
// the Cilium-owned native-vpc identity dimensions already validated on the
// endpoint. It is used when metadata cannot be resolved yet during creation.
func (e *Endpoint) setNativeVPCInitLabels(ctx context.Context) bool {
	identityLabels := labels.Labels{
		labels.IDNameInit: labels.NewLabel(labels.IDNameInit, "", labels.LabelSourceReserved),
	}
	if option.Config.EnableNativeVPC {
		e.unconditionalLock()
		e.cleanNativeVPCOwnedLabelConflicts()
		for key, lbl := range e.labels.IdentityLabels() {
			if lbl.Source == labels.LabelSourceVNI || lbl.Source == labels.LabelSourceInterface || lbl.Source == labels.LabelSourceSG {
				identityLabels[key] = lbl
			}
		}
		e.unlock()
	}
	return e.UpdateLabels(ctx, labels.LabelSourceAny, identityLabels, nil, true)
}

// metadataResolver will resolve the endpoint's metadata from a metadata
// resolver.
//
//   - restoredEndpoint - should be set to 'true' if the endpoint is being
//     restored.
//
//   - blocking - will block this function until the endpoint receives a new
//     security identity, and it is regenerated. If 'false', this
//     operation will be done in the background and 'regenTriggered'
//     will always be 'false'.
//
//   - bwm - the bandwidth manager used to update the bandwidth policy for this
//     endpoint.
//
//   - resolveMetadata - the metadata resolver that will be used to retrieve this
//     endpoint's metadata.
func (e *Endpoint) metadataResolver(ctx context.Context,
	restoredEndpoint, blocking bool,
	baseLabels labels.Labels,
	resolveMetadata MetadataResolverCB,
) (regenTriggered bool, err error) {
	if !e.K8sNamespaceAndPodNameIsSet() {
		e.Logger(resolveLabels).Debug("Namespace and Pod are not set")
		return false, nil
	}

	// copy the base labels into this local variable
	// so that we don't override 'baseLabels'.
	controllerBaseLabels := labels.NewFrom(baseLabels)
	startSGRevision := e.getNativeVPCSGRevision()

	ns, podName := e.GetK8sNamespace(), e.GetK8sPodName()

	pod, k8sMetadata, err := resolveMetadata(ns, podName, e.K8sUID)
	if err != nil {
		if restoredEndpoint && k8sErrors.IsNotFound(err) {
			e.Logger(resolveLabels).Info(
				"Unable to resolve metadata during endpoint restoration. Is the pod still running?",
				logfields.Error, err,
			)
		} else {
			e.Logger(resolveLabels).Warn(
				"Unable to fetch kubernetes labels",
				logfields.Error, err,
			)
		}

		// If we were unable to fetch the k8s endpoints then
		// we will mark the endpoint with the init identity.
		if !restoredEndpoint {
			// Only mark the endpoint with the 'init' identity if we are not
			// restoring the endpoint from a restart.
			regenTriggered := e.setNativeVPCInitLabels(ctx)
			if blocking {
				return regenTriggered, err
			}
		}
		return false, err
	}

	// Merge the labels retrieved from the 'resolveMetadata' into the base
	// labels.
	controllerBaseLabels.MergeLabels(k8sMetadata.IdentityLabels)

	// A Pod watcher may have applied a newer SG annotation while this metadata
	// request was in flight. Do not let this stale snapshot overwrite it.
	if option.Config.EnableNativeVPC {
		if !e.acceptNativeVPCPodSnapshot(pod, startSGRevision) {
			staleErr := fmt.Errorf("stale pod metadata for native-vpc security groups")
			if !restoredEndpoint {
				regenTriggered := e.setNativeVPCInitLabels(ctx)
				if blocking {
					return regenTriggered, staleErr
				}
			}
			return false, staleErr
		}
	} else {
		e.SetPod(pod)
	}
	e.SetK8sMetadata(k8sMetadata.ContainerPorts)

	var (
		sgLabels labels.Labels
		sgErr    error
	)
	if option.Config.EnableNativeVPC {
		sgLabels, _, sgErr = nativevpc.SecurityGroupIdentityLabelsFromPod(pod, e.containerIfName)
		if sgErr != nil {
			e.Logger(resolveLabels).Error(
				"Invalid native-vpc security group annotation; keeping the last known security group labels",
				logfields.Error, sgErr,
				logfields.K8sPodName, pod.Namespace+"/"+pod.Name,
			)
		}
	} else {
		sgLabels = labels.Labels{}
	}

	// Native-vpc: keep the endpoint's VNI converged with the pod's tunnel_key
	// annotation (decision table in SyncVNIFromPodAnnotation: absent -> native
	// scheme; valid non-zero -> VNIID; zero/invalid -> error + native
	// fallback). If it changed, the updated VNIID flows into the VNI identity
	// label below (control plane), the local ipcache registration via the
	// identity sync (cache plane), and the CONFIG(native_vpc_vni) load-time
	// datapath value on endpoint reload (forwarding plane). This is the
	// control-plane half of the
	// fallback sequence (restart kube-ovn-controller, then restart cilium)
	// documented in the native-vpc design page.
	if e.SyncVNIFromPodAnnotation(pod) {
		e.Logger(resolveLabels).Info("Native-vpc VNI updated from pod annotation",
			logfields.VNIID, e.GetVNIID())
	}

	e.UpdateNoTrackRules(func() string {
		value, _ := annotation.Get(pod, annotation.NoTrack, annotation.NoTrackAlias)
		return value
	}())
	e.UpdateBandwidthPolicy(pod.Annotations)

	// Handle DisableSourceIPVerification annotation.
	// This must happen before UpdateLabels so we can track if SIP setting changed
	// and ensure datapath regeneration is triggered if labels don't change.
	sipChanged := e.ApplySourceIPVerificationFromAnnotation(pod.Annotations, k8sMetadata.NamespaceAnnotations)
	if sipChanged {
		e.Logger(resolveLabels).Info("Source IP verification setting changed from pod annotation")
	}

	// If 'baseLabels' are not set then 'controllerBaseLabels' only contains
	// labels from k8s. Thus, we should only replace the labels that have their
	// source as 'k8s' otherwise we will risk on replacing other labels that
	// were added from other sources.
	source := labels.LabelSourceK8s
	if len(baseLabels) != 0 {
		source = labels.LabelSourceAny
	}

	// Inject/refresh the VNI identity label so the identity/policy plane
	// carries the same scope as the (VNI, IP) ipcache/datapath key. The VNI is
	// kube-ovn's tunnel_key: the VPC (logical router) key, so all subnets of a
	// VPC share one scope (kube-ovn releases before the VPC scope wrote the
	// subnet key).
	labelsChanged := false
	sgApplied := false
	var currentSGLabels labels.Labels
	e.unconditionalLock()
	if option.Config.EnableNativeVPC {
		// Remove the semantically-wrong legacy "vpc:vpc=<vni>" label on
		// upgrade. Also remove the current VNI label when VNI resets to 0.
		// These are real removals (not ModifyIdentityLabels, whose delete moves
		// labels to Disabled and would block a later 0->N recovery).
		if e.replaceIdentityLabels(legacyVPCLabelSource, labels.Labels{}) != 0 {
			labelsChanged = true
		}
		if e.GetVNIID() == 0 && e.replaceIdentityLabels(labels.LabelSourceVNI, labels.Labels{}) != 0 {
			labelsChanged = true
		}
		// A changed VNI (restore after N -> M) must replace the label here:
		// UpdateLabels below filters by the k8s source and never replaces a
		// label of the vni source.
		if vni := e.GetVNIID(); vni > 0 && e.replaceIdentityLabels(labels.LabelSourceVNI, vniIdentityLabels(vni)) != 0 {
			labelsChanged = true
		}
		var sgChanged bool
		sgApplied, currentSGLabels, sgChanged = e.applyNativeVPCMetadataLabelsLocked(sgLabels, sgErr, startSGRevision)
		if sgChanged {
			labelsChanged = true
		}
	} else if rev := e.replaceIdentityLabels(labels.LabelSourceSG, labels.Labels{}); rev != 0 {
		labelsChanged = true
	}
	// The interface label is reconciled in both modes: native-vpc injects it
	// from CNI_IFNAME, while disabling the mode removes a label restored from
	// a previous run.
	if rev, _ := e.syncInterfaceIdentityLabelLocked(); rev != 0 {
		labelsChanged = true
	}
	e.unlock()

	if option.Config.EnableNativeVPC {
		if vni := e.GetVNIID(); vni > 0 {
			controllerBaseLabels.MergeLabels(vniIdentityLabels(vni))
		}
		if ifLabels := interfaceIdentityLabels(e.containerIfName); len(ifLabels) > 0 {
			// Keep the interface label when baseLabels make UpdateLabels use a
			// sourceFilter of Any, as well as on the K8s-only path.
			controllerBaseLabels.MergeLabels(ifLabels)
		}
		if sgApplied {
			controllerBaseLabels.MergeLabels(sgLabels)
		} else {
			// baseLabels may force UpdateLabels to use sourceFilter=Any. Keep
			// the current SG labels in that input so a malformed or stale
			// snapshot cannot strip protection from a running endpoint.
			controllerBaseLabels.MergeLabels(currentSGLabels)
		}
	}

	updateTriggered := e.UpdateLabels(ctx, source, controllerBaseLabels, k8sMetadata.InfoLabels, blocking)
	if option.Config.EnableNativeVPC {
		// The watcher may have updated SG labels while UpdateLabels was
		// running. Re-read the endpoint's latest Pod snapshot together with its
		// revision so this resolver cannot leave a newer assignment overwritten
		// or unresolved.
		if currentPod, sgRevision := e.getPodAndNativeVPCSGRevision(); currentPod != nil {
			if e.syncSecurityGroupLabelsFromPodAtRevision(currentPod, sgRevision) {
				if e.runIdentityResolver(ctx, blocking, 0) {
					regenTriggered = true
				}
			}
		}
	}
	if labelsChanged && !updateTriggered {
		e.Logger(resolveLabels).Info("Updated native-vpc identity label during metadata reconciliation")
		regenTriggered = e.runIdentityResolver(ctx, blocking, 0) || regenTriggered
	}
	regenTriggered = updateTriggered || regenTriggered

	// If SIP setting changed but UpdateLabels did not trigger regeneration (e.g., during
	// endpoint restore or when identity labels are unchanged), we must explicitly trigger
	// a datapath regeneration to apply the new SIP setting to the BPF datapath.
	if sipChanged && !regenTriggered {
		e.Logger(resolveLabels).Info("Triggering datapath regeneration for source IP verification change")
		regenMetadata := &regeneration.ExternalRegenerationMetadata{
			Reason:            "source IP verification annotation applied",
			RegenerationLevel: regeneration.RegenerateWithDatapath,
		}
		if regen, _ := e.SetRegenerateStateIfAlive(regenMetadata); regen {
			e.Regenerate(regenMetadata)
			regenTriggered = true
		}
	}

	return regenTriggered, nil
}

// K8sMetadata is a collection of Kubernetes-related metadata that are fetched
// from Kubernetes.
type K8sMetadata struct {
	ContainerPorts       []slim_corev1.ContainerPort
	IdentityLabels       labels.Labels
	InfoLabels           labels.Labels
	NamespaceAnnotations map[string]string
}

// MetadataResolverCB provides an implementation for resolving the endpoint
// metadata for an endpoint such as the associated labels and annotations.
type MetadataResolverCB func(ns, podName, uid string) (pod *slim_corev1.Pod, k8sMetadata *K8sMetadata, err error)

// RunMetadataResolver starts a controller associated with the received
// endpoint which will periodically attempt to resolve the metadata for the
// endpoint and update the endpoint with the related. It stops resolving after
// either the first successful metadata resolution or when the endpoint is
// removed.
//
// baseLabels contains the list of labels use as "base" for the endpoint.
// The labels retrieved from 'MetadataResolverCB' will be merged into the
// baseLabels and put into the endpoint.
// If this list is empty, the labels set on the endpoint will be
// replaced by the labels returned 'MetadataResolverCB' as long their source
// matches the source of the labels already present on the endpoint.
//
// restoredEndpoint should be set to 'true' if the endpoint is being restored.
// If this is set to false and the resolver is unable to retrieve the endpoint
// labels from k8s, the endpoint will be set with the 'init' identity.
//
// blocking - will block this function until the endpoint receives a new
// security identity, and it is regenerated. If 'false', this
// operation will be done in the background and 'regenTriggered'
// will always be 'false'.
//
// This assumes that after the initial successful resolution, other mechanisms
// will handle updates (such as pkg/k8s/watchers informers).
func (e *Endpoint) RunMetadataResolver(restoredEndpoint, blocking bool, baseLabels labels.Labels, resolveMetadata MetadataResolverCB) (regenTriggered bool) {
	var regenTriggeredCh chan bool
	callerBlocked := false
	if blocking {
		regenTriggeredCh = make(chan bool)
		callerBlocked = true
	}
	controllerName := resolveLabels + "-" + e.GetK8sNamespaceAndPodName()

	e.controllers.UpdateController(controllerName,
		controller.ControllerParams{
			// Do not run this controller again after returning.
			RunInterval: 0,
			Group:       resolveLabelsControllerGroup,
			DoFunc: func(ctx context.Context) error {
				regenTriggered, err := e.metadataResolver(ctx, restoredEndpoint, blocking, baseLabels, resolveMetadata)

				// Check if the caller is still blocked.
				// It might already have been unblocked in a previous run, where resolving metadata
				// resulted in a regeneration even though it returned an error.
				if callerBlocked {
					select {
					case <-e.aliveCtx.Done():
					case regenTriggeredCh <- regenTriggered:
						// First regeneration will close the channel and unblock the caller.
						// This might be the case even if resolving metadata resulted in an error.
						close(regenTriggeredCh)
						callerBlocked = false
					}
				}

				return err
			},
			Context: e.aliveCtx,
		},
	)

	// If the caller wants this function to be blocking while resolving
	// identities / regenerating then we will wait for the first result of
	// `e.metadataResolver` before returning.
	if blocking {
		select {
		case regenTriggered, ok := <-regenTriggeredCh:
			return regenTriggered && ok
		case <-e.aliveCtx.Done():
			return false
		}
	}
	return false
}

// RunRestoredMetadataResolver starts a controller associated with the received
// endpoint which will periodically attempt to resolve the metadata for the
// endpoint and update the endpoint with the related. It stops resolving after
// either the first successful metadata resolution or when the endpoint is
// removed.
//
// This assumes that after the initial successful resolution, other mechanisms
// will handle updates (such as pkg/k8s/watchers informers).
func (e *Endpoint) RunRestoredMetadataResolver(resolveMetadata MetadataResolverCB) {
	e.RunMetadataResolver(true, false, nil, resolveMetadata)
}

// ModifyIdentityLabels changes the custom and orchestration identity labels of an endpoint.
// Labels can be added or deleted. If a label change is performed, the
// endpoint will receive a new identity and will be regenerated. Both of these
// operations will happen in the background.
// ValidateNativeVPCIdentityLabels rejects labels that are owned by the CNI or
// Pod security-group annotation and must not be supplied through an API.
func ValidateNativeVPCIdentityLabels(lbls labels.Labels) error {
	for key, lbl := range lbls {
		if isNativeVPCOwnedIdentityKey(key) ||
			lbl.Source == labels.LabelSourceVNI || lbl.Source == labels.LabelSourceInterface || lbl.Source == labels.LabelSourceSG {
			return fmt.Errorf("native-vpc identity label %q is managed by Cilium", key)
		}
	}
	return nil
}

func (e *Endpoint) ModifyIdentityLabels(source string, addLabels, delLabels labels.Labels, updateJitter time.Duration) error {
	if option.Config.EnableNativeVPC {
		if err := ValidateNativeVPCIdentityLabels(addLabels); err != nil {
			return err
		}
		if err := ValidateNativeVPCIdentityLabels(delLabels); err != nil {
			return err
		}
	}
	if err := e.lockAlive(); err != nil {
		return err
	}

	changed, err := e.labels.ModifyIdentityLabels(addLabels, delLabels)
	if err != nil {
		e.unlock()
		return err
	}

	// If the client made a request to modify labels, even if there was
	// no new labels added or deleted then we can safely remove the init
	// label. This is a workaround to allow the cilium-docker plugin
	// to remove endpoints in 'init' state if the containers were not
	// started with any label.
	if len(addLabels) == 0 && len(delLabels) == 0 && e.IsInit() {
		idLabls := e.labels.IdentityLabels()
		delete(idLabls, labels.IDNameInit)
		e.replaceIdentityLabels(source, idLabls)
		changed = true
	}
	if changed {
		// Mark with StateWaitingForIdentity, it will be set to
		// StateWaitingToRegenerate after the identity resolution has been
		// completed
		e.setState(StateWaitingForIdentity, "Triggering identity resolution due to updated identity labels")

		e.identityRevision++
	}
	e.unlock()

	if changed {
		e.runIdentityResolver(context.Background(), false, updateJitter)
	}
	return nil
}

// IsInit returns true if the endpoint still hasn't received identity labels,
// i.e. has the special identity with label reserved:init.
func (e *Endpoint) IsInit() bool {
	init, found := e.labels.GetIdentityLabel(labels.IDNameInit)
	return found && init.Source == labels.LabelSourceReserved
}

// InitWithIngressLabels initializes the endpoint with reserved:ingress.
// It should only be used for the ingress endpoint.
func (e *Endpoint) InitWithIngressLabels(ctx context.Context, launchTime time.Duration) {
	if !e.isIngress {
		return
	}

	epLabels := labels.Labels{}
	epLabels.MergeLabels(labels.LabelIngress)

	// Give the endpoint a security identity
	newCtx, cancel := context.WithTimeout(ctx, launchTime)
	defer cancel()
	e.UpdateLabels(newCtx, labels.LabelSourceAny, epLabels, epLabels, true)
	if errors.Is(newCtx.Err(), context.DeadlineExceeded) {
		e.getLogger().Warn("Timed out while updating security identify for host endpoint", logfields.Error, newCtx.Err())
	}
}

// InitWithNodeLabels initializes the endpoint with the known node labels as
// well as reserved:host. It should only be used for the host endpoint.
func (e *Endpoint) InitWithNodeLabels(ctx context.Context, nodeLabels map[string]string, launchTime time.Duration) {
	if !e.IsHost() {
		return
	}

	epLabels := labels.Labels{}
	epLabels.MergeLabels(labels.LabelHost)

	// Initialize with known node labels.
	newLabels := labels.Map2Labels(nodeLabels, labels.LabelSourceK8s)
	newIdtyLabels, _ := labelsfilter.Filter(newLabels)
	epLabels.MergeLabels(newIdtyLabels)

	// Give the endpoint a security identity
	newCtx, cancel := context.WithTimeout(ctx, launchTime)
	defer cancel()
	e.UpdateLabels(newCtx, labels.LabelSourceAny, epLabels, epLabels, true)
	if errors.Is(newCtx.Err(), context.DeadlineExceeded) {
		e.getLogger().Warn("Timed out while updating security identify for host endpoint", logfields.Error, newCtx.Err())
	}
}

// UpdateLabels is called to update the labels of an endpoint for the given
// 'sourceFilter', if 'source' is 'LabelSourceAny' then all labels are replaced.
// Calls to this function do not necessarily mean that the labels actually
// changed. The container runtime layer will periodically synchronize labels.
//
// The specified 'sourceFilter' will only remove the labels with that same
// source.
// For example:
// If the endpoint contains `k8s:foo=bar` and
// if 'sourceFilter' is 'cni' with labels `cni:bar=bar`, the result is:
//
//	`k8s:foo=bar` + `cni:bar=bar` - The "foo=bar" label is kept.
//
// if 'sourceFilter' is 'any' with labels `cni:bar=bar`, the result is:
//
//	`cni:bar=bar` - The "foo=bar" gets removed.
//
// If a net label changed was performed, the endpoint will receive a new
// security identity and will be regenerated. Both of these operations will
// run first synchronously if 'blocking' is true, and then in the background.
//
// Returns 'true' if endpoint regeneration was triggered.
func (e *Endpoint) UpdateLabels(ctx context.Context, sourceFilter string, identityLabels, infoLabels labels.Labels, blocking bool) (regenTriggered bool) {
	e.getLogger().Debug(
		"Refreshing labels of endpoint",
		logfields.SourceFilter, sourceFilter,
		logfields.IdentityLabels, identityLabels,
		logfields.InfoLabels, infoLabels,
	)

	if err := e.lockAlive(); err != nil {
		e.logDisconnectedMutexAction(err, "when trying to refresh endpoint labels")
		return false
	}

	e.replaceInformationLabels(sourceFilter, infoLabels)
	// replace identity labels and update the identity if labels have changed
	rev := e.replaceIdentityLabels(sourceFilter, identityLabels)

	// If the endpoint is in an 'init' state we need to remove this label
	// regardless of the "sourceFilter". Otherwise, we face risk of leaving the
	// endpoint with the reserved:init state forever.
	// We will perform the replacement only if:
	// - there are new identity labels being added;
	// - the sourceFilter is not any; If it is "any" then it was already
	//   replaced by the previous replaceIdentityLabels call.
	// - the new identity labels don't contain the reserved:init label
	// - the endpoint is in this init state.
	if len(identityLabels) != 0 &&
		sourceFilter != labels.LabelSourceAny &&
		!identityLabels.HasInitLabel() &&
		e.IsInit() {

		idLabls := e.labels.IdentityLabels()
		delete(idLabls, labels.IDNameInit)
		rev = e.replaceIdentityLabels(labels.LabelSourceAny, idLabls)
	}

	e.unlock()
	if rev != 0 {
		return e.runIdentityResolver(ctx, blocking, 0)
	}

	return false
}

// UpdateLabelsFrom is a convenience function to update an endpoint's identity
// labels from any source.
func (e *Endpoint) UpdateLabelsFrom(oldLbls, newLbls map[string]string, source string) error {
	newLabels := labels.Map2Labels(newLbls, source)
	newIdtyLabels, _ := labelsfilter.Filter(newLabels)
	oldLabels := labels.Map2Labels(oldLbls, source)
	oldIdtyLabels, _ := labelsfilter.Filter(oldLabels)

	ciliumIdentityMaxJitter := option.Config.CiliumIdentityMaxJitter
	err := e.ModifyIdentityLabels(source, newIdtyLabels, oldIdtyLabels, ciliumIdentityMaxJitter)
	if err != nil {
		e.getLogger().Debug(
			"Error while updating endpoint with new labels",
			logfields.Error, err,
		)
		return err
	}

	e.getLogger().Debug(
		"Updated endpoint with new labels",
		logfields.Labels, newIdtyLabels,
	)
	return nil
}

func (e *Endpoint) identityResolutionIsObsolete(myChangeRev int) bool {
	// Check if the endpoint has since received a new identity revision, if
	// so, abort as a new resolution routine will have been started.
	return myChangeRev != e.identityRevision
}

// runIdentityResolver resolves the numeric identity for the set of labels that
// are currently configured on the endpoint.
//
// Must be called with e.mutex NOT held.
func (e *Endpoint) runIdentityResolver(ctx context.Context, blocking bool, updateJitter time.Duration) (regenTriggered bool) {
	err := e.rlockAlive()
	if err != nil {
		// If a labels update and an endpoint delete API request arrive
		// in quick succession, this could occur; in that case, there's
		// no point updating the controller.
		e.getLogger().Info(
			"Cannot run labels resolver",
			logfields.Error, err,
		)
		return false
	}
	newLabels := e.labels.IdentityLabels()
	e.runlock()
	scopedLog := e.getLogger().With(logfields.IdentityLabels, newLabels)

	// If we are certain we can resolve the identity without accessing the KV
	// store, do it first synchronously right now. This can reduce the number
	// of regenerations for the endpoint during its initialization.
	regenTriggered = false
	if blocking || identity.IdentityAllocationIsLocal(newLabels) {
		scopedLog.Info("Resolving identity labels (blocking)")
		regenTriggered, err = e.identityLabelsChanged(ctx)
		if err != nil {
			if errors.Is(err, ErrNotAlive) {
				scopedLog.Debug("not changing endpoint identity because endpoint is in process of being removed")
				return false
			}
			scopedLog.Warn("Error changing endpoint identity", logfields.Error, err)
		}
	} else {
		scopedLog.Info("Resolving identity labels (non-blocking)")
	}

	ctrlName := resolveIdentity + "-" + strconv.FormatUint(uint64(e.ID), 10)
	e.controllers.UpdateController(ctrlName,
		controller.ControllerParams{
			Group: resolveIdentityControllerGroup,
			DoFunc: func(ctx context.Context) error {
				_, err := e.identityLabelsChanged(ctx)
				if errors.Is(err, ErrNotAlive) {
					e.getLogger().Debug("not changing endpoint identity because endpoint is in process of being removed")
					return controller.NewExitReason("Endpoint disappeared")
				}
				return err
			},
			RunInterval: 5 * time.Minute,
			Context:     e.aliveCtx,
			Jitter:      updateJitter,
		},
	)

	return regenTriggered
}

func (e *Endpoint) identityLabelsChanged(ctx context.Context) (regenTriggered bool, err error) {
	// e.setState() called below, can't take a read lock.
	if err := e.lockAlive(); err != nil {
		return false, err
	}
	newLabels := e.labels.IdentityLabels()
	myChangeRev := e.identityRevision
	scopedLog := e.getLogger().With(
		logfields.IdentityLabels, newLabels,
	)

	// Since we unlocked the endpoint and re-locked, the label update may already be obsolete
	if e.identityResolutionIsObsolete(myChangeRev) {
		e.unlock()
		scopedLog.Debug("Endpoint identity has changed, aborting resolution routine in favour of new one")
		return false, nil
	}

	if e.SecurityIdentity != nil && e.SecurityIdentity.Labels.Equals(newLabels) {
		// Sets endpoint state to ready if was waiting for identity
		if e.getState() == StateWaitingForIdentity {
			e.setState(StateReady, "Set identity for this endpoint")
		}
		e.unlock()
		scopedLog.Debug("Endpoint labels unchanged, skipping resolution of identity")
		return false, nil
	}

	// Unlock the endpoint mutex for the possibly long lasting kvstore operation
	e.unlock()
	scopedLog.Debug("Resolving identity for labels")

	// Typically, SelectorCache notification happens from the identityWatcher,
	// requiring a round-trip to the kvstore to start updating policies for
	// other endpoints on the node.
	//
	// To get a jump start on plumbing the handling of the identity for
	// this endpoint, trigger the early notification via this call. If the
	// identity is new, then this will start updating the policy for other
	// co-located endpoints without having to wait for that RTT.
	//
	// This must happen before triggering regeration, as this ID must be
	// plumbed in to the SelectorCache in order for policy to correctly apply
	// to this endpoint. Fortunately AllocateIdentity() will synchronously
	// update the SelectorCache, so there are no problems here.
	notifySelectorCache := true
	allocatedIdentity, _, err := e.allocator.AllocateIdentity(ctx, newLabels, notifySelectorCache, identity.InvalidIdentity)
	if err != nil {
		err = fmt.Errorf("unable to resolve identity: %w", err)
		e.LogStatus(Other, Warning, err.Error()+" (will retry)")
		return false, err
	}

	// When releasing identities after allocation due to either failure of
	// allocation or due a no longer used identity we want to operation to
	// continue even if the parent has given up. The Release operation
	// has an internal timeout based on the configuration to avoid blocking
	// forever in case of connectivity problems.
	releaseNewlyAllocatedIdentity := func() {
		_, err := e.allocator.Release(context.Background(), allocatedIdentity, false)
		if err != nil {
			// non fatal error as keys will expire after lease expires but log it
			scopedLog.Warn(
				"Unable to release newly allocated identity again",
				logfields.Error, err,
				logfields.IdentityNew, allocatedIdentity.ID,
			)
		}
	}

	if err := e.lockAlive(); err != nil {
		releaseNewlyAllocatedIdentity()
		return false, err
	}

	// Since we unlocked the endpoint and re-locked, the label update may already be obsolete
	if e.identityResolutionIsObsolete(myChangeRev) {
		e.unlock()

		releaseNewlyAllocatedIdentity()

		return false, nil
	}

	// If endpoint has an old identity, defer release of it to the end of
	// the function after the endpoint structured has been unlocked again
	oldIdentity := e.SecurityIdentity
	if oldIdentity != nil {
		// The identity of the endpoint is changing, delay the use of
		// the identity by a grace period to give all other cluster
		// nodes a chance to adjust their policies first. This requires
		// to unlock the endpoit and then lock it again.
		//
		// If the identity change is from init -> *, don't delay the
		// use of the identity as we want the init duration to be as
		// short as possible.
		if allocatedIdentity.ID != oldIdentity.ID && oldIdentity.ID != identity.ReservedIdentityInit {
			e.unlock()

			scopedLog.Debug("Applying grace period before regeneration due to identity change")
			time.Sleep(option.Config.IdentityChangeGracePeriod)

			if err := e.lockAlive(); err != nil {
				releaseNewlyAllocatedIdentity()
				return false, err
			}

			// Since we unlocked the endpoint and re-locked, the label update may already be obsolete
			if e.identityResolutionIsObsolete(myChangeRev) {
				e.unlock()
				releaseNewlyAllocatedIdentity()
				return false, nil
			}
		}
	}

	scopedLog.Debug(
		"Assigned new identity to endpoint",
		logfields.IdentityNew, allocatedIdentity.StringID(),
	)

	identityToRelease := e.SetIdentity(allocatedIdentity)

	if identityToRelease != nil {
		_, err := e.allocator.Release(context.Background(), identityToRelease, false)
		if err != nil {
			scopedLog.Warn(
				"Unable to release old endpoint identity",
				logfields.Error, err,
				logfields.IdentityOld, identityToRelease.ID,
			)
		}
	}

	readyToRegenerate := false
	regenMetadata := &regeneration.ExternalRegenerationMetadata{
		Reason:            "updated security labels",
		RegenerationLevel: regeneration.RegenerateWithDatapath,
	}

	// Regeneration is only triggered once the endpoint ID has been
	// assigned. This ensures that on the initial creation, the endpoint is
	// not generated until the endpoint ID has been assigned. If the
	// identity is resolved before the endpoint ID is assigned, the
	// regeneration is deferred into endpointmanager.AddEndpoint(). If the
	// identity is not allocated yet when endpointmanager.AddEndpoint() is
	// called, the controller calling identityLabelsChanged() will trigger
	// the regeneration as soon as the identity is known.
	if e.ID != 0 {
		readyToRegenerate = e.setRegenerateStateLocked(regenMetadata)
	}

	// Unconditionally force policy recomputation after a new identity has been
	// assigned.
	e.forcePolicyComputation()

	// Trigger the sync-to-k8s-ciliumendpoint controller to sync the new
	// endpoint's identity.
	e.controllers.TriggerController(EndpointSyncControllerName(e.ID))

	e.unlock()

	if readyToRegenerate {
		e.Regenerate(regenMetadata)
	}

	return readyToRegenerate, nil
}

// SetPolicyRevision sets the endpoint's policy revision with the given
// revision.
func (e *Endpoint) SetPolicyRevision(rev uint64) {
	// Wait for any in-progress regenerations to finish.
	e.buildMutex.Lock()
	defer e.buildMutex.Unlock()

	if err := e.lockAlive(); err != nil {
		return
	}
	e.setPolicyRevision(rev)
	e.unlock()
}

// setPolicyRevision sets the endpoint's policy revision with the given
// revision.
func (e *Endpoint) setPolicyRevision(rev uint64) {
	if rev <= e.policyRevision {
		return
	}

	now := time.Now()
	e.policyRevision = rev
	e.UpdateLogger(map[string]any{
		logfields.DatapathPolicyRevision: e.policyRevision,
	})
	for ps := range e.policyRevisionSignals {
		select {
		case <-ps.ctx.Done():
			close(ps.ch)
			ps.done(now)
			delete(e.policyRevisionSignals, ps)
		default:
			if rev >= ps.wantedRev {
				close(ps.ch)
				ps.done(now)
				delete(e.policyRevisionSignals, ps)
			}
		}
	}
}

// cleanPolicySignals closes and removes all policy revision signals.
func (e *Endpoint) cleanPolicySignals() {
	now := time.Now()
	for w := range e.policyRevisionSignals {
		w.done(now)
		close(w.ch)
	}
	e.policyRevisionSignals = map[*policySignal]bool{}
}

// policySignal is used to mark when a wanted policy wantedRev is reached
type policySignal struct {
	// wantedRev specifies which policy revision the signal wants.
	wantedRev uint64
	// ch is the channel that signalizes once the policy revision wanted is reached.
	ch chan struct{}
	// ctx is the context for the policy signal request.
	ctx context.Context
	// done is a callback to call for this policySignal. It is in addition to the
	// ch above.
	done func(ts time.Time)
}

// WaitForPolicyRevision returns a channel that is closed when one or more of
// the following conditions have met:
//   - the endpoint is disconnected state
//   - the endpoint's policy revision reaches the wanted revision
//
// When the done callback is non-nil it will be called just before the channel is closed.
func (e *Endpoint) WaitForPolicyRevision(ctx context.Context, rev uint64, done func(ts time.Time)) <-chan struct{} {
	// NOTE: unconditionalLock is used here because this method handles endpoint in disconnected state on its own
	e.unconditionalLock()
	defer e.unlock()

	if done == nil {
		done = func(time.Time) {}
	}

	ch := make(chan struct{})
	if e.policyRevision >= rev || e.state == StateDisconnected {
		close(ch)
		done(time.Now())
		return ch
	}
	ps := &policySignal{
		wantedRev: rev,
		ctx:       ctx,
		ch:        ch,
		done:      done,
	}
	if e.policyRevisionSignals == nil {
		e.policyRevisionSignals = map[*policySignal]bool{}
	}
	e.policyRevisionSignals[ps] = true
	return ch
}

// IsDisconnecting returns true if the endpoint is being disconnected or
// already disconnected
//
// This function must be called after re-acquiring the endpoint mutex to verify
// that the endpoint has not been removed in the meantime.
//
// endpoint.mutex must be held in read mode at least
func (e *Endpoint) IsDisconnecting() bool {
	return e.state == StateDisconnected || e.state == StateDisconnecting
}

func (e *Endpoint) syncEndpointHeaderFile(reasons []string) {
	e.buildMutex.Lock()
	defer e.buildMutex.Unlock()

	startTime := time.Now()
	// The following GetDNSRules call will acquire a read-lock on the IPCache.
	// Because IPCache itself will potentially acquire endpoint locks in its
	// critical section, we must _not_ hold endpoint.mutex while calling
	// GetDNSRules, to avoid a deadlock between IPCache and the endpoint. It is
	// okay to hold endpoint.buildMutex, however.
	rules := e.dnsRulesAPI.GetDNSRules(e.ID)

	if err := e.lockAlive(); err != nil {
		// endpoint was removed in the meanwhile, return
		return
	}
	defer e.unlock()

	// Update DNSRules if any. This is needed because DNSRules also encode allowed destination IPs
	// and those can change anytime we have identity updates in the cluster.
	e.setDNSRulesLocked(rules)

	if err := e.writeHeaderfile(e.StateDirectoryPath()); err != nil {
		e.getLogger().Warn(
			"Could not sync header file",
			logfields.Error, err,
			logfields.Reason, reasons,
		)
	} else {
		e.getLogger().Debug("Endpoint header and config file sync completed",
			logfields.Reason, reasons,
			logfields.Duration, time.Since(startTime))
	}
}

// SyncEndpointHeaderFile triggers the header file sync to the ep_config.h
// file. This includes updating the current DNS History information.
func (e *Endpoint) SyncEndpointHeaderFile() {
	if trigger := e.dnsHistoryTrigger.Load(); trigger != nil {
		trigger.TriggerWithReason("SyncEndpointDNSState")
	}
}

// Delete cleans up all resources associated with this endpoint, including the
// following:
// * all goroutines managed by this Endpoint (EventQueue, Controllers)
// * removal from the endpointmanager, resulting in new events not taking effect
// on this endpoint
// * cleanup of datapath state (BPF maps, proxy configuration, directories)
// * releasing of the reference to its allocated security identity
func (e *Endpoint) Delete(conf DeleteConfig) []error {
	errs := []error{}

	e.Stop()

	// Wait for any pending endpoint regenerate() calls to finish. The
	// latter bails out after taking the lock when it detects that the
	// endpoint state is disconnecting.
	e.buildMutex.Lock()
	defer e.buildMutex.Unlock()

	// Lock out any other writers to the endpoint.  In case multiple delete
	// requests have been enqueued, have all of them except the first
	// return here. Ignore the request if the endpoint is already
	// disconnected.
	if err := e.lockAlive(); err != nil {
		return []error{}
	}
	e.setState(StateDisconnecting, "Deleting endpoint")

	if option.Config.IPAM == ipamOption.IPAMENI || option.Config.IPAM == ipamOption.IPAMAzure || option.Config.IPAM == ipamOption.IPAMAlibabaCloud ||
		(option.Config.IPAM == ipamOption.IPAMDelegatedPlugin && option.Config.InstallUplinkRoutesForDelegatedIPAM) {
		e.getLogger().Debug(
			"Deleting endpoint routing rules",
		)

		// This is a best-effort attempt to cleanup. We expect there to be one
		// ingress rule and multiple egress rules. If we find more rules than
		// expected, we delete all rules referring to a per-ENI routing table ID.
		if e.IPv4.IsValid() {
			if err := linuxrouting.Delete(e.getLogger(), e.IPv4); err != nil {
				errs = append(errs, fmt.Errorf("unable to delete endpoint routing rules: %w", err))
			}
		}

		if e.IPv6.IsValid() {
			if err := linuxrouting.Delete(e.getLogger(), e.IPv6); err != nil {
				errs = append(errs, fmt.Errorf("unable to delete endpoint routing rules: %w", err))
			}
		}
	}

	if e.noTrackPort > 0 {
		e.getLogger().Debug(
			"Deleting endpoint NOTRACK rules",
		)

		if e.IPv4.IsValid() {
			e.ipTablesManager.RemoveNoTrackRules(e.IPv4, e.noTrackPort)
		}
		if e.IPv6.IsValid() {
			e.ipTablesManager.RemoveNoTrackRules(e.IPv6, e.noTrackPort)
		}
	}

	// If dry mode is enabled, no changes to system state are made.
	if !e.isProperty(PropertyFakeEndpoint) {
		// Set the Endpoint's interface down to prevent it from passing any traffic
		// after its tc filters are removed.
		if err := e.setDown(); err != nil {
			errs = append(errs, err)
		}

		// Detach the endpoint program from any tc(x) hooks.
		e.orchestrator.Unload(e.createEpInfoCache(""))

		// Delete the endpoint's entries from the global cilium_(egress)call_policy
		// maps and remove per-endpoint cilium_calls_ and cilium_policy_v2_ map pins.
		if err := e.deleteMaps(); err != nil {
			errs = append(errs, err...)
		}
	}

	errs = append(errs, e.leaveLocked(conf)...)
	e.unlock()

	return errs
}

// setDown sets the Endpoint's underlying interface down. If the interface
// cannot be retrieved, returns nil.
func (e *Endpoint) setDown() error {
	link, err := safenetlink.LinkByName(e.HostInterface())
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		// No interface, nothing to do.
		return nil
	}
	if err != nil {
		return fmt.Errorf("setting interface %s down: %w", e.HostInterface(), err)
	}
	if link.Attrs().Index != e.GetIfIndex() {
		// Interface with an index different from the one we were expecting.
		// This can occur if the endpoint was deleted and recreated while the
		// old endpoint's setDown() was executing. In this case, we should not
		// set the new interface down.
		return nil
	}

	return netlink.LinkSetDown(link)
}

// WaitForFirstRegeneration waits for the endpoint to complete its first full regeneration.
func (e *Endpoint) WaitForFirstRegeneration(ctx context.Context) error {
	e.getLogger().Info("Waiting for endpoint to be generated")

	// Default timeout for PUT /endpoint/{id} is 60 seconds, so put timeout
	// in this function a bit below that timeout. If the timeout for clients
	// in API is below this value, they will get a message containing
	// "context deadline exceeded" if the operation takes longer than the
	// client's configured timeout value.
	ctx, cancel := context.WithTimeout(ctx, EndpointGenerationTimeout)

	// Check the endpoint's state and labels periodically.
	ticker := time.NewTicker(1 * time.Second)
	defer func() {
		cancel()
		ticker.Stop()
	}()

	// Wait for any successful BPF regeneration, which is indicated by any
	// positive policy revision (>0). As long as at least one BPF
	// regeneration is successful, the endpoint has network connectivity
	// so we can return from the creation API call.
	revCh := e.WaitForPolicyRevision(ctx, 1, nil)

	for {
		select {
		case <-revCh:
			if ctx.Err() == nil {
				// At least one BPF regeneration has successfully completed.
				return nil
			}

		case <-ctx.Done():
		case <-ticker.C:
			if err := e.rlockAlive(); err != nil {
				return fmt.Errorf("endpoint was deleted while waiting for initial endpoint generation to complete")
			}
			e.runlock()
		}

		if ctx.Err() != nil {
			return fmt.Errorf("timeout while waiting for initial endpoint generation to complete: %w", ctx.Err())
		}
	}
}

// SetDefaultConfiguration sets the default configuration options for its
// boolean configuration options and for policy enforcement based off of the
// global policy enforcement configuration options. If the configuration option to
// keep endpoint configuration during endpoint restore is enabled, this is a
// no-op.
func (e *Endpoint) SetDefaultConfiguration() {
	e.unconditionalLock()
	defer e.unlock()

	if option.Config.KeepConfig {
		return
	}
	e.setDefaultPolicyConfig()
}

func (e *Endpoint) setDefaultPolicyConfig() {
	e.SetDefaultOpts(option.Config.Opts)
	alwaysEnforce := policy.GetPolicyEnabled() == option.AlwaysEnforce
	e.desiredPolicy.SelectorPolicy.IngressPolicyEnabled = alwaysEnforce
	e.desiredPolicy.SelectorPolicy.EgressPolicyEnabled = alwaysEnforce
}

// GetCreatedAt returns the endpoint creation time.
func (e *Endpoint) GetCreatedAt() time.Time {
	return e.createdAt
}

// GetPropertyValue returns the endpoint property value for this key.
func (e *Endpoint) GetPropertyValue(key string) any {
	e.mutex.RWMutex.RLock()
	defer e.mutex.RWMutex.RUnlock()
	return e.properties[key]
}

// SetPropertyValue sets the endpoint property value for this key.
func (e *Endpoint) SetPropertyValue(key string, value any) any {
	e.mutex.RWMutex.Lock()
	defer e.mutex.RWMutex.Unlock()
	old := e.properties[key]
	e.properties[key] = value
	return old
}

// IsProperty checks if the value of the properties map is set, it's a boolean
// and its value is 'true'.
func (e *Endpoint) IsProperty(propertyKey string) bool {
	e.mutex.RWMutex.RLock()
	defer e.mutex.RWMutex.RUnlock()
	return e.isProperty(propertyKey)
}

// isProperty checks if the value of the properties map is set, it's a boolean
// and its value is 'true'.
func (e *Endpoint) isProperty(propertyKey string) bool {
	if v, ok := e.properties[propertyKey]; ok {
		isSet, ok := v.(bool)
		return ok && isSet
	}
	return false
}

func (e *Endpoint) GetContainerNetnsPath() string {
	return e.containerNetnsPath
}

func (e *Endpoint) SetContainerNetnsPath(path string) {
	e.containerNetnsPath = path
}
