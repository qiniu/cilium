// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// vip-qos runs on the Linux LB ingress nodes, before kube-proxy DNAT. It is
// deliberately independent of endpoint bandwidth, Pod churn and the agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typed "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

const errKey = "error"

func watch(ctx context.Context, logger *slog.Logger, c config, n nft, client typed.CoreV1Interface) error {
	lw := cache.NewFilteredListWatchFromClient(client.RESTClient(), "services", metav1.NamespaceAll, func(*metav1.ListOptions) {})
	informer := cache.NewSharedIndexInformer(lw, &corev1.Service{}, 0, cache.Indexers{})
	wake := make(chan struct{}, 1)
	notify := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	handler := cache.FilteringResourceEventHandler{FilterFunc: func(obj any) bool {
		if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = tomb.Obj
		}
		svc, ok := obj.(*corev1.Service)
		if !ok {
			return true
		}
		_, annotated := svc.Annotations[annotation]
		return svc.Spec.Type == corev1.ServiceTypeLoadBalancer && annotated
	}, Handler: cache.ResourceEventHandlerFuncs{AddFunc: func(any) { notify() }, UpdateFunc: func(any, any) { notify() }, DeleteFunc: func(any) { notify() }}}
	if _, err := informer.AddEventHandler(handler); err != nil {
		return err
	}
	go informer.Run(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return ctx.Err()
	}
	reconcile := func() error {
		old, err := n.read(ctx)
		if err != nil {
			return err
		}
		objs := informer.GetStore().List()
		services := make([]*corev1.Service, 0, len(objs))
		for _, o := range objs {
			services = append(services, o.(*corev1.Service))
		}
		wanted, warnings := c.plan(services, old.rates)
		for _, w := range warnings {
			logger.Warn("VIP bandwidth configuration", errKey, w)
		}
		batch := c.batch(old, wanted)
		if batch != "" {
			_, err = n.run(ctx, batch, "-f", "-")
		}
		return errors.Join(err, errors.Join(warnings...))
	}
	// The periodic pass retries failed transactions. The owned table survives
	// normal shutdown; do not remove a working limit during agent replacement.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		if err := reconcile(); err != nil {
			_ = os.Remove(readyFile)
			if ctx.Err() == nil {
				logger.Error("VIP bandwidth controller not ready", errKey, err)
			}
		} else if err := os.WriteFile(readyFile, nil, 0o600); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		case <-wake:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
}

const readyFile = "/run/vip-qos/ready"

func run(ctx context.Context, logger *slog.Logger) error {
	node := flag.String("node", os.Getenv("NODE_NAME"), "local Kubernetes node name")
	nodes := flag.String("ingress-nodes", "", "fixed comma-separated global budget participants (all replicas must agree)")
	devices := flag.String("external-devices", "", "interfaces receiving original client to VIP traffic")
	peers := flag.String("external-cidrs", "", "trusted external source IPv4 prefixes, comma separated")
	cleanup := flag.Bool("cleanup", false, "remove only the owned nftables table in this network namespace and exit")
	flag.Parse()
	singleton, err := net.Listen("unix", "@cilium.vip-ingress-qos.v1")
	if err != nil {
		return fmt.Errorf("another writer in this network namespace: %w", err)
	}
	defer singleton.Close()
	n := nft{binary: "nft"}
	if *cleanup {
		old, err := n.read(ctx)
		if err != nil {
			return err
		}
		if old.present {
			_, err = n.run(ctx, "delete table ip "+table+"\n", "-f", "-")
		}
		return err
	}
	if err := os.Remove(readyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c, err := parseConfig(*node, *nodes, *devices, *peers)
	if err != nil {
		return err
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	client, err := typed.NewForConfig(cfg)
	if err != nil {
		return err
	}
	return watch(ctx, logger, c, n, client)
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(ctx, logger); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("VIP bandwidth controller stopped", errKey, err)
		os.Exit(1)
	}
}
