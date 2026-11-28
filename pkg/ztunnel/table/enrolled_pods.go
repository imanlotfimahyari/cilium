// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission

package table

import (
	"github.com/cilium/hive/job"
	"github.com/cilium/statedb"
	"github.com/cilium/statedb/index"
	"github.com/cilium/statedb/reconciler"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cilium/cilium/pkg/k8s"
	"github.com/cilium/cilium/pkg/k8s/client"
	slimv1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	"github.com/cilium/cilium/pkg/k8s/utils"
)

const EnrollmentLabel = "io.cilium/mtls-enabled"

type EnrolledPod struct {
	Namespace, Name, UID, ServiceAccount string
}

func (EnrolledPod) TableHeader() []string {
	return []string{"Namespace", "Pod", "UID", "ServiceAccount"}
}

func (pod EnrolledPod) TableRow() []string {
	return []string{pod.Namespace, pod.Name, pod.UID, pod.ServiceAccount}
}

// NewEnrolledPodsTable watches only opted-in pods. Remote opted-in workloads
// must be visible to xDS on every node, not just on the pod's node.
func NewEnrolledPodsTable(jg job.Group, db *statedb.DB, cs client.Clientset, enabled bool) (statedb.Table[EnrolledPod], error) {
	pods, err := statedb.NewTable(db, "mtls-opted-in-pods", statedb.Index[EnrolledPod, string]{
		Name: "uid",
		FromObject: func(pod EnrolledPod) index.KeySet {
			return index.NewKeySet(index.String(pod.UID))
		},
		FromKey: index.String,
		Unique:  true,
	})
	if err != nil || !enabled || !cs.IsEnabled() {
		return pods, err
	}

	watcher := utils.ListerWatcherWithModifiers(
		utils.ListerWatcherFromTyped(cs.Slim().CoreV1().Pods("")),
		func(opts *metav1.ListOptions) { opts.LabelSelector = EnrollmentLabel + "=true" },
	)
	err = k8s.RegisterReflector(jg, db, k8s.ReflectorConfig[EnrolledPod]{
		Name:          "mtls-opted-in-pods",
		Table:         pods,
		ListerWatcher: watcher,
		MetricScope:   "Pod",
		Transform: func(_ statedb.ReadTxn, obj any) (EnrolledPod, bool) {
			pod, ok := obj.(*slimv1.Pod)
			if !ok || pod.Spec.HostNetwork || pod.Labels["app"] == "ztunnel-cilium" {
				return EnrolledPod{}, false
			}
			return EnrolledPod{
				Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID),
				ServiceAccount: pod.Spec.ServiceAccountName,
			}, true
		},
	})
	return pods, err
}

func PodToEnrollment(pod EnrolledPod, deleted bool) (*EnrolledNamespace, statedb.DeriveResult) {
	enrollment := &EnrolledNamespace{
		Name: pod.Namespace, PodName: pod.Name, PodUID: pod.UID,
		ServiceAccount: pod.ServiceAccount, Status: reconciler.StatusPending(),
	}
	if deleted {
		return enrollment, statedb.DeriveDelete
	}
	return enrollment, statedb.DeriveInsert
}

func PodIsEnrolled(txn statedb.ReadTxn, table statedb.Table[*EnrolledNamespace], namespace, uid string) bool {
	if uid == "" {
		return false
	}
	_, _, found := table.Get(txn, EnrolledNamespaceByName(namespace+"/"+uid))
	return found
}
