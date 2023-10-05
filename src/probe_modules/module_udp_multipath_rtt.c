/*
 * Zmap Copyright 2023 DE-CIX Management GmbH.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <assert.h>

#include <errno.h>

#include "../../lib/blocklist.h"
#include "../../lib/includes.h"
#include "../../lib/xalloc.h"
#include "../../lib/lockfd.h"
#include "util.h"
#include "logger.h"
#include "validate.h"
#include "probe_modules.h"
#include "packet.h"
#include "aesrand.h"
#include "state.h"
#include "module_udp.h"
#include "cachehash.h"
#include "module_icmp_echoscan_sweeproutes.h"

#define MAX_UDP_PAYLOAD_LEN 1472
#define ICMP_HEADER_SIZE 8

static size_t udp_fixed_payload_len = 0;

static cachehash *ch = NULL;

static int num_ports;
static struct state_conf *myconf;
static int current_mac = 1;
static int probes_count;
probe_module_t module_udp_multipath_rtt;

int udp_multipath_global_initialize(struct state_conf *conf) {
	myconf = conf;
	probes_count = conf->packet_streams;
	num_ports = conf->source_port_last - conf->source_port_first + 1;
	int res = init_macs_hashmap(conf, &ch);
	if (res) {
		return EXIT_FAILURE;
	} else {
		return EXIT_SUCCESS;
	}
}

int udp_multipath_global_cleanup(UNUSED struct state_conf *zconf,
		       UNUSED struct state_send *zsend,
		       UNUSED struct state_recv *zrecv)
{
	cachehash_free(ch, NULL);
	ch = NULL;
	return EXIT_SUCCESS;
}

int udp_multipath_init_perthread(void *buf, macaddr_t *src, macaddr_t *gw, UNUSED void **arg_ptr)
{
	memset(buf, 0, MAX_PACKET_SIZE);
	struct ether_header *eth_header = (struct ether_header *)buf;
	make_eth_header(eth_header, src, gw);
	struct ip *ip_header = (struct ip *)(&eth_header[1]);
	uint16_t ip_len = htons(sizeof(struct ip) + sizeof(struct udphdr) +
				udp_fixed_payload_len);
	make_ip_header(ip_header, IPPROTO_UDP, ip_len);

	struct udphdr *udp_header = (struct udphdr *)(&ip_header[1]);
	uint16_t udp_len = sizeof(struct udphdr) + udp_fixed_payload_len;
	make_udp_header(udp_header, udp_len);

	return EXIT_SUCCESS;
}

static char *get_prefix_from_ip(ipaddr_n_t ip) {
	char *ip_str = make_ip_str(ip);
	char *last_sep = strrchr(ip_str, '.');
	size_t len = last_sep - ip_str;
	char *prefix = (char *) malloc(sizeof(char) * len + 1);
	strncpy(prefix, ip_str, len);
	prefix[len] = '\0';
	free(ip_str);
	return prefix;
}

//encode 4 bits from time_us, 5 from mac index, 7 form time_s
static inline uint16_t set_udp_len(long usec,
				   long sec,
				   unsigned int mac_index) {

	if (mac_index > 32) {
		log_fatal("udp_multipath_rtt", "too many mac addresses. could not encode into 5 bit");
	}
	//mask microseconds
	uint16_t usec_masked = (uint16_t) (usec & 0xF0000) >> 4;

	//mask mac_index
	uint32_t mac_index_masked = (mac_index & 0xF) << 7;

	//take least significant 7 bits from timestamp seconds
	uint16_t seconds_masked = (uint16_t) sec & 0x0000007F << 1;

	//concat microseconds, mac_index and checksum by bitwise OR operation to form seq_num header field
	uint32_t result = usec_masked | mac_index_masked | seconds_masked;
	return result;

}

int udp_multipath_make_packet(void *buf, size_t *buf_len, ipaddr_n_t src_ip,
		    ipaddr_n_t dst_ip, port_n_t dport, uint8_t ttl,
		    uint32_t *validation, int probe_num, UNUSED void *arg)
{
	struct ether_header *eth_header = (struct ether_header *)buf;
	struct ip *ip_header = (struct ip *)(&eth_header[1]);
	struct udphdr *udp_header = (struct udphdr *)&ip_header[1];
	size_t headers_len = sizeof(struct ether_header) + sizeof(struct ip) +
			     sizeof(struct udphdr);

	ip_header->ip_src.s_addr = src_ip;
	ip_header->ip_dst.s_addr = dst_ip;
	ip_header->ip_ttl = ttl;

	//lookup macs for prefix
	char *prefix = get_prefix_from_ip(dst_ip);
	char **macs = cachehash_get(ch, prefix, strlen(prefix));
	if (macs == NULL) {
		log_fatal("tcp_synscan_multipath", "no macs found for target ip");
	}
	free(prefix);

	//get number of mac addresses
	int num_macs = 0;
	while (macs[num_macs] != NULL) {
		++num_macs;
	}

	//select mac address from mac address list based on probe num
	int pos = probe_num % num_macs;
	char *dst_macStr = macs[pos];

	//increase the probes counter
	if ((current_mac < num_macs) && (probe_num == (myconf->packet_streams - 1))) {
		myconf->packet_streams += probes_count;
		current_mac++;
	}

	//modify dst mac
	parse_mac(eth_header->ether_dhost, dst_macStr);

	// get send time
	struct timeval tv;
	gettimeofday(&tv, NULL);

	udp_header->uh_sport = htons(validation[0]);
	udp_header->uh_dport = dport;
	//encode 4 bits from time_us, 5 from mac index, 7 form time_s
	uint32_t udp_len = set_udp_len(tv.tv_usec, tv.tv_sec, pos);
	udp_header->len = udp_len;
	//encode 16 bits from time_us
	uint16_t udp_check = (uint16_t) tv.tv_usec;
	udp_header->check= udp_check;

	// checksum value must be zero when calculating packet's checksum
	ip_header->ip_sum = 0;
	ip_header->ip_sum = zmap_ip_checksum((unsigned short *)ip_header);

	// Once all probes for current IP have been sent, reset the values.
	if ((probe_num + 1) == probes_count * num_macs) {
		myconf->packet_streams = probes_count;
		current_mac = 1;
	}
	// Output the total length of the packet
	*buf_len = headers_len + udp_fixed_payload_len;
	return EXIT_SUCCESS;
}

void udp_multipath_process_packet(const u_char *packet, UNUSED uint32_t len,
			fieldset_t *fs, UNUSED uint32_t *validation,
			struct timespec ts)
{
	struct ether_header *eth_header = (struct ether_header *) &packet[0];
	fs_add_string(fs, "ether_shost", make_eth_str(eth_header->ether_shost), 1);
	fs_add_string(fs, "ether_dhost", make_eth_str(eth_header->ether_dhost), 1);
	struct ip *ip_hdr = get_ip_header(packet, len);
	assert(ip_hdr);
	if (ip_hdr->ip_p == IPPROTO_ICMP) {
		struct icmp *icmp = (struct icmp *)((char *)ip_hdr + 4 * ip_hdr->ip_hl);
		struct ip *ip_inner = (struct ip *)((char *)icmp + ICMP_HEADER_SIZE);
		size_t inner_packet_len = len - (4 * ip_hdr->ip_hl + ICMP_HEADER_SIZE);

		//mask seconds
		uint32_t recv_timestamp_ts = (uint32_t) ts.tv_sec & 0x0000007F;
		//mask microseconds
		uint32_t recv_timestamp_us = (uint32_t) (ts.tv_nsec / 1000) & 0x000FFFFF;

		struct udphdr *udp = get_udp_header(ip_inner, inner_packet_len);
		fs_add_uint64(fs, "sport", ntohs(udp->uh_sport));
		fs_add_uint64(fs, "dport", ntohs(udp->uh_dport));
		fs_add_uint64(fs, "udp_pkt_size", ntohs(udp->uh_ulen));


		// parse sent time from response
		uint16_t udp_len = udp->len;
		uint32_t high_usec = (uint32_t) ( udp_len & 0xF000 ) << 4;

		uint16_t check = udp->check;
		uint32_t sent_timestamp_us = high_usec | (uint32_t) check;
		uint32_t sent_timestamp_ts = (uint32_t) udp_len & 0x007f;

		uint32_t rtt_us = (recv_timestamp_ts - sent_timestamp_ts) * 1000000
				  + (recv_timestamp_us - sent_timestamp_us);

		fs_add_uint64(fs, "sent_timestamp_ts", sent_timestamp_ts);
		fs_add_uint64(fs, "sent_timestamp_us", sent_timestamp_us);
		fs_add_uint64(fs, "recv_timestamp_ts", recv_timestamp_ts);
		fs_add_uint64(fs, "recv_timestamp_us", recv_timestamp_us);
		fs_add_uint64(fs, "rtt_us", rtt_us);

		char *prefix = get_prefix_from_ip(ip_hdr->ip_src.s_addr);
		char **macs = cachehash_get(ch, prefix, strlen(prefix));
		free(prefix);

		//select mac address from mac address list based on mac_index in ack num
		int pos = (int) (udp_len & 0x00000F80) >> 7;
		char *dst_macStr = macs[pos];
		fs_add_string(fs, "eth_sent_payload_dst", dst_macStr, 0);

		fs_add_constchar(fs, "classification", "icmp");
		fs_add_bool(fs, "success", 1);

		fs_add_null(fs, "data");
		fs_populate_icmp_from_iphdr(ip_hdr, len, fs);
	} else {
		fs_add_null(fs, "sport");
		fs_add_null(fs, "dport");
		fs_add_null(fs, "udp_pkt_size");
		fs_add_null(fs, "sent_timestamp_ts");
		fs_add_null(fs, "sent_timestamp_us");
		fs_add_null(fs, "recv_timestamp_ts");
		fs_add_null(fs, "recv_timestamp_us");
		fs_add_null(fs, "rtt_us");
		fs_add_null(fs, "eth_sent_payload_dst");
		fs_add_constchar(fs, "classification", "other");
		fs_add_bool(fs, "success", 0);
		fs_add_null(fs, "data");
		fs_add_null_icmp(fs);
	}
}

int udp_multipath_validate_packet(const struct ip *ip_hdr, uint32_t len,
	UNUSED uint32_t *src_ip, UNUSED uint32_t *validation,
	UNUSED const struct port_conf *ports)
{
	if (ip_hdr->ip_p != IPPROTO_ICMP) {
		return PACKET_INVALID;
	}
	struct ip *ip_inner;
	size_t ip_inner_len;
	if (icmp_helper_validate(ip_hdr, len, sizeof(struct udphdr),
				 &ip_inner,
				 &ip_inner_len) == PACKET_INVALID) {
		return PACKET_INVALID;
	}
	struct udphdr *udp = get_udp_header(ip_inner, ip_inner_len);
	// we can always check the destination port because this is the
	// original packet and wouldn't have been altered by something
	// responding on a different port
	uint16_t dport = ntohs(udp->uh_dport);
	uint16_t sport = udp->uh_sport;

	// the validation provided is based on the ICMP header. We must compute the original based on the quoted IP/UDP
	uint32_t inner_validation[VALIDATE_BYTES /
			    sizeof(uint32_t)];
	validate_gen(ip_inner->ip_src.s_addr, ip_inner->ip_dst.s_addr,
		     udp->uh_dport,
		     (uint8_t *)inner_validation);
	uint16_t val = htons(inner_validation[0]);
	if (sport != val) {
		return PACKET_INVALID;
	}
	if (!check_dst_port(dport, num_ports, validation)) {
		return PACKET_INVALID;
	}
	return PACKET_VALID;
}

static fielddef_t fields[] = {
    {.name = "ether_shost",
    	.type = "string",
    	.desc = "the ethernet source of the ICMP dst unreachable"},
    {.name = "ether_dhost",
    	.type = "string",
    	.desc = "the ethernet destination of the ICMP dst unreachable"},
    {.name = "sport", .type = "int", .desc = "UDP source port"},
    {.name = "dport", .type = "int", .desc = "UDP destination port"},
    {.name = "udp_pkt_size", .type = "int", .desc = "UDP packet length"},
    {.name = "sent_timestamp_ts",
	    .type = "int",
	    .desc = "timestamp of sent probe in seconds since Epoch"},
    {.name = "sent_timestamp_us",
	    .type = "int",
	    .desc = "microsecond part of sent timestamp"},
    {.name = "recv_timestamp_ts",
	    .type = "int",
	    .desc = "timestamp of receive probe in seconds since Epoch"},
    {.name = "recv_timestamp_us",
	    .type = "int",
	    .desc = "microsecond part of receive timestamp"},
    {.name = "rtt_us",
	    .type = "int",
	    .desc = "round-trip time in microseconds"},
    {.name = "eth_sent_payload_dst",
	    .type = "string",
	    .desc = "the ethernet destination read from payload"},
    CLASSIFICATION_SUCCESS_FIELDSET_FIELDS,
    {.name = "data", .type = "binary", .desc = "UDP payload"},
    ICMP_FIELDSET_FIELDS,
};

probe_module_t module_udp_multipath_rtt = {
    .name = "udp_multipath_rtt",
    .max_packet_length = 0, // set in init
    .pcap_filter = "icmp[0] == 3",
    .pcap_snaplen =
	MAX_UDP_PAYLOAD_LEN + 20 + 24, // Ether Header, IP Header with Options
    .port_args = 1,
    .thread_initialize = &udp_multipath_init_perthread,
    .global_initialize = &udp_multipath_global_initialize,
    .make_packet = &udp_multipath_make_packet,
    .print_packet = &udp_print_packet,
    .validate_packet = &udp_multipath_validate_packet,
    .process_packet = &udp_multipath_process_packet,
    .close = &udp_multipath_global_cleanup,
    .helptext = "Probe module that sends UDP packets to hosts over multiple "
		"egress intrefaces including a send timestamp to compute"
		"RTT samples",
    .fields = fields,
    .numfields = sizeof(fields) / sizeof(fields[0])};
