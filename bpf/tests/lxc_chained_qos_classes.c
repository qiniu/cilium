// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#include "common.h"
#include "pktgen.h"

/* The queue a generic-veth endpoint with a north-south override is given
 * for each kind of peer.
 */
#define ENABLE_IPV4			1
#define ENABLE_IPV6			1
#define ENABLE_BANDWIDTH_MANAGER	1
#define ENABLE_CHAINED_QOS_CLASSES	1

#define POD_IP			v4_pod_one
#define POD_PORT		__bpf_htons(222)
#define POD_EP_ID		233
#define PEER_PORT		__bpf_htons(111)

#define PEER_POD		v4_pod_two
#define PEER_WORLD		v4_ext_one
#define PEER_CIDR		v4_ext_two
#define PEER_SERVICE		v4_svc_one

#define POD_IDENTITY		112233
#define IFB			42
#define BAND			0xc1700002

static volatile const __u8 *peer_mac = mac_one;
static volatile const __u8 *pod_mac = mac_two;

#include "lib/bpf_lxc.h"

ASSIGN_CONFIG(__u16, endpoint_id, POD_EP_ID)
ASSIGN_CONFIG(union v4addr, endpoint_ipv4, { .be32 = v4_pod_one })
ASSIGN_CONFIG(union v6addr, endpoint_ipv6, { .addr = v6_pod_one_addr })
ASSIGN_CONFIG(bool, cni_chaining_generic_veth, true)

#include "lib/ipcache.h"
#include "lib/policy.h"

static __always_inline int build_packet(struct __ctx_buff *ctx, __be32 peer, bool ingress)
{
	struct pktgen builder;
	struct tcphdr *l4;
	void *data;

	pktgen__init(&builder, ctx);

	if (ingress)
		l4 = pktgen__push_ipv4_tcp_packet(&builder, (__u8 *)peer_mac, (__u8 *)pod_mac,
						  peer, POD_IP, PEER_PORT, POD_PORT);
	else
		l4 = pktgen__push_ipv4_tcp_packet(&builder, (__u8 *)pod_mac, (__u8 *)peer_mac,
						  POD_IP, peer, POD_PORT, PEER_PORT);
	if (!l4)
		return TEST_ERROR;

	data = pktgen__push_data(&builder, default_data, sizeof(default_data));
	if (!data)
		return TEST_ERROR;

	pktgen__finish(&builder);
	return 0;
}

static __always_inline int run(struct __ctx_buff *ctx, bool ingress)
{
	struct qos_link_key key = { .ep_id = POD_EP_ID, .ifindex = ctx->ifindex };
	struct qos_links links = { .out = IFB, .in = BAND };
	struct lb4_key svc = { .address = PEER_SERVICE };
	struct lb4_service none = {};

	map_update_elem(&cilium_qos_ifb, &key, &links, BPF_ANY);
	ipcache_v4_add_world_entry();
	ipcache_v4_add_entry(PEER_POD, 0, POD_IDENTITY, 0, 0);
	ipcache_v4_add_entry(PEER_CIDR, 0, CIDR_IDENTITY_RANGE_START, 0, 0);
	/* What the agent keeps for the address of a Service. */
	map_update_elem(&cilium_lb4_services_v2, &svc, &none, BPF_ANY);

	/* Not what the endpoint program is to leave behind. */
	ctx->priority = 7;

	if (ingress) {
		policy_add_ingress_allow_l3_l4_entry(0, 0, 0, 0);
		return pod_receive_packet(ctx);
	}
	policy_add_egress_allow_l3_l4_entry(0, 0, 0, 0);
	return pod_send_packet(ctx);
}

static __always_inline int check(const struct __ctx_buff *ctx, bool ingress, __u32 north_south)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = (void *)(long)ctx_data(ctx);
	data_end = (void *)(long)ctx->data_end;

	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");

	status_code = data;
	if (ingress) {
		assert(*status_code != CTX_ACT_DROP);
		assert(ctx->priority == BAND + north_south);
	} else {
		assert(*status_code == TC_ACT_REDIRECT);
		assert(ctx->priority ==
		       (north_south ? QOS_EGRESS_NORTH_SOUTH : QOS_EGRESS_CLASS));
		/* TC_PRIO_MAX: no band of a later qdisc is selected by it. */
		assert(!(ctx->priority & 0xf));
	}

	test_finish();
}

#define QOS_CLASS_TEST(name, peer, ingress, north_south)			\
PKTGEN("tc", #name)								\
int qos_##name##_pktgen(struct __ctx_buff *ctx)					\
{										\
	return build_packet(ctx, peer, ingress);				\
}										\
										\
SETUP("tc", #name)								\
int qos_##name##_setup(struct __ctx_buff *ctx)					\
{										\
	return run(ctx, ingress);						\
}										\
										\
CHECK("tc", #name)								\
int qos_##name##_check(const struct __ctx_buff *ctx)					\
{										\
	return check(ctx, ingress, north_south);				\
}

QOS_CLASS_TEST(01_egress_to_pod_is_default, PEER_POD, false, 0)
QOS_CLASS_TEST(02_egress_to_world_is_north_south, PEER_WORLD, false, 1)
QOS_CLASS_TEST(03_egress_to_cidr_is_north_south, PEER_CIDR, false, 1)
QOS_CLASS_TEST(04_ingress_from_pod_is_default, PEER_POD, true, 0)
QOS_CLASS_TEST(05_ingress_from_world_is_north_south, PEER_WORLD, true, 1)
QOS_CLASS_TEST(06_ingress_from_cidr_is_north_south, PEER_CIDR, true, 1)
QOS_CLASS_TEST(07_ingress_from_service_is_default, PEER_SERVICE, true, 0)
