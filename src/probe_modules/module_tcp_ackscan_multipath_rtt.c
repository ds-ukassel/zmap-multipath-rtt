/*
 * ZMap Copyright 2013 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

// probe module for performing TCP SYN scans

#include <stdlib.h>

#include <string.h>
#include <assert.h>

#include "../../lib/includes.h"
#include "../fieldset.h"
#include "probe_modules.h"
#include "packet.h"
#include "validate.h"
#include "util.h"
#include "logger.h"
#include "module_icmp_echoscan_sweeproutes.h"
#include "module_tcp_synscan.h"
#include "module_tcp_synscan_multipath_rtt.h"

#define ZMAP_TCP_SYNSCAN_TCP_HEADER_LEN 24
#define ZMAP_TCP_SYNSCAN_PACKET_LEN 58

probe_module_t module_tcp_ackscan_multipath_rtt;
static map_t hm = NULL;

static struct state_conf *myconf;
static uint16_t num_source_ports;
static int current_mac = 1;
static int probes_count;


static int ackscan_multipath_global_initialize(struct state_conf *conf)
{
	myconf = conf;
	probes_count = conf->packet_streams;
	num_source_ports =
		conf->source_port_last - conf->source_port_first + 1;
	int res = init_macs_hashmap(conf, &hm);
	if (res) {
		return EXIT_FAILURE;
	} else {
		return  EXIT_SUCCESS;
	}
}

static int synscan_global_cleanup(UNUSED struct state_conf *zconf,
				UNUSED struct state_send *zsend,
				UNUSED struct state_recv *zrecv)
{
	hashmap_free(hm);
	hm = NULL;
	return EXIT_SUCCESS;
}

static int ackscan_init_perthread(void *buf, macaddr_t *src, macaddr_t *gw,
			   UNUSED void **arg_ptr)
{
	struct ether_header *eth_header = (struct ether_header *)buf;
	make_eth_header(eth_header, src, gw);
	struct ip *ip_header = (struct ip *)(&eth_header[1]);
	uint16_t len =
		htons(sizeof(struct ip) + ZMAP_TCP_SYNSCAN_TCP_HEADER_LEN);
	make_ip_header(ip_header, IPPROTO_TCP, len);
	struct tcphdr *tcp_header = (struct tcphdr *)(&ip_header[1]);
	make_tcp_header(tcp_header, TH_ACK);
	set_mss_option(tcp_header);
	return EXIT_SUCCESS;
}

static inline uint16_t set_src_port(long sec, int probe_num) {


	log_debug("tcp_synscan_multipath", "probe_num: %i", probe_num);

	//take least significant 10 bits from probe_num and shift them to the left
	uint16_t probe_num_masked = (uint16_t) probe_num << 6;

	log_debug("tcp_synscan_multipath", "probe_num_masked: %u", probe_num_masked);

	//take least significant 6 bits from timestamp seconds
	uint16_t seconds_masked = (uint16_t) sec & 0x3F;

	log_debug("tcp_synscan_multipath", "seconds_masked: %u", seconds_masked);

	//concatenate and return
	uint16_t result = probe_num_masked | seconds_masked;

	return result;
}

static inline uint32_t set_ack_num(long usec,
				   long sec,
				   unsigned int mac_index) {

	if (mac_index > 31) {
		log_fatal("tcp_synscan_multipath", "too many mac addresses. could not encode into 4 bit");
	}
	//mask microseconds
	uint32_t usec_masked = (usec & 0x000FFFFF) << 12; //only last 20 bits are used in tv.usec

	//mask mac_index
	uint32_t mac_index_masked = (mac_index & 0x1F) << 7;

	//take least significant 7 bits from timestamp seconds
	uint32_t seconds_masked = (uint32_t) (sec & 0x0000003F) << 1;

	//concat microseconds, mac_index and checksum by bitwise OR operation to form seq_num header field
	uint32_t result = usec_masked | mac_index_masked | seconds_masked;
	int parity = __builtin_parity(result);
	return result | (uint32_t) parity;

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

static int synscan_multipath_make_packet(void *buf, size_t *buf_len, ipaddr_n_t src_ip,
			       ipaddr_n_t dst_ip, port_n_t dport,
			       uint8_t ttl, uint32_t *validation,
			       int probe_num, UNUSED void *arg) {
	struct ether_header *eth_header = (struct ether_header *) buf;
	struct ip *ip_header = (struct ip *) (&eth_header[1]);
	struct tcphdr *tcp_header = (struct tcphdr *) (&ip_header[1]);
	uint32_t tcp_seq = validation[0];


	ip_header->ip_src.s_addr = src_ip;
	ip_header->ip_dst.s_addr = dst_ip;
	ip_header->ip_ttl = ttl;


	//lookup macs for prefix
	char *prefix = get_prefix_from_ip(dst_ip);
	char **macs;
	hashmap_get(hm, prefix, (any_t *) &macs);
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

	//encode send time and mac index into source port
//	uint16_t sport = set_src_port(tv.tv_sec, probe_num);

	//encode send time nanoseconds and checksum in ack
	uint32_t tcp_ack = set_ack_num(tv.tv_usec, tv.tv_sec, pos);

	port_h_t sport = get_src_port(num_source_ports, probe_num, validation);
	tcp_header->th_sport = htons(sport);
	tcp_header->th_dport = dport;
	tcp_header->th_seq = tcp_seq;
	tcp_header->th_ack = htonl(tcp_ack);
	// checksum value must be zero when calculating packet's checksum
	tcp_header->th_sum = 0;
	tcp_header->th_sum = tcp_checksum(ZMAP_TCP_SYNSCAN_TCP_HEADER_LEN,
			     ip_header->ip_src.s_addr,
			     ip_header->ip_dst.s_addr, tcp_header);

	// checksum value must be zero when calculating packet's checksum
	ip_header->ip_sum = 0;
	ip_header->ip_sum = zmap_ip_checksum((unsigned short *) ip_header);

	// Once all probes for current IP have been sent, reset the values.
	if ((probe_num + 1) == probes_count * num_macs) {
		myconf->packet_streams = probes_count;
		current_mac = 1;
	}
	*buf_len = ZMAP_TCP_SYNSCAN_PACKET_LEN;
	return EXIT_SUCCESS;
}

static int ackscan_multipath_validate_packet(const struct ip *ip_hdr, uint32_t len,
				   uint32_t *src_ip, uint32_t *validation,
				   const struct port_conf *ports)
{
	if (ip_hdr->ip_p == IPPROTO_TCP) {
		struct tcphdr *tcp = get_tcp_header(ip_hdr, len);
		if (!tcp) {
//			log_debug("tcp_ackscan_multipath", "packet in validation not tcp");
			return PACKET_INVALID;
		}
		port_h_t sport = ntohs(tcp->th_sport);
		port_h_t dport = ntohs(tcp->th_dport);
		// validate source port
		if (!check_src_port(sport, ports)) {
//			log_debug("tcp_ackscan_multipath", "packet failed in src port validation");
			return PACKET_INVALID;
		}

		// check whether we'll ever send to this IP during the scan
		if (!blocklist_is_allowed(*src_ip)) {
//			log_debug("tcp_ackscan_multipath", "packet not from whitelisted IP");
			return PACKET_INVALID;
		}
		// validate destination port
		char **macs;
		char *prefix = get_prefix_from_ip(ip_hdr->ip_src.s_addr);
		hashmap_get(hm, prefix, (any_t *) &macs);
		if (macs == NULL){
			return PACKET_INVALID;
		}
		free(prefix);
		int num_macs = 0;
		while (macs[num_macs] != NULL) {
			++num_macs;
		}
		if (!custom_check_dst_port(dport, num_macs, num_source_ports, validation)) {
//			log_debug("tcp_synscan_multipath", "packet failed in dport validation");
			return PACKET_INVALID;
		}
		if (htonl(tcp->th_seq) == (u_int32_t) 0) {
			return PACKET_INVALID;
		}
	} else if (ip_hdr->ip_p == IPPROTO_ICMP) {
		struct ip *ip_inner;
		size_t ip_inner_len;
		if (custom_icmp_helper_validate(ip_hdr, len, sizeof(struct tcphdr),
					 &ip_inner,
					 &ip_inner_len) == PACKET_INVALID) {
			return PACKET_INVALID;
		}
		struct tcphdr *tcp = get_tcp_header(ip_inner, ip_inner_len);
		if (!tcp) {
			return PACKET_INVALID;
		}
		// we can always check the destination port because this is the
		// original packet and wouldn't have been altered by something
		// responding on a different port. Note this is *different*
		// than the logic above because we're validating the probe packet
		// rather than the response packet
		port_h_t sport = ntohs(tcp->th_sport);
		port_h_t dport = ntohs(tcp->th_dport);
		if (!check_src_port(dport, ports)) {
			return PACKET_INVALID;
		}
		validate_gen(ip_hdr->ip_dst.s_addr, ip_inner->ip_dst.s_addr,
			     tcp->th_dport, (uint8_t *)validation);
		if (!check_dst_port(sport, num_source_ports, validation)) {
			return PACKET_INVALID;
		}
	} else {
		return PACKET_INVALID;
	}
	return PACKET_VALID;
}


static void ackscan_multipath_process_packet(const u_char *packet, UNUSED uint32_t len,
				   fieldset_t *fs,
				   UNUSED uint32_t *validation,
				   struct timespec ts) {
	struct ether_header *eth_header = (struct ether_header *) &packet[0];
	fs_add_string(fs, "ether_shost", make_eth_str(eth_header->ether_shost), 1);
	fs_add_string(fs, "ether_dhost", make_eth_str(eth_header->ether_dhost), 1);
	struct ip *ip_hdr = get_ip_header(packet, len);
	assert(ip_hdr);

	//mask seconds
	uint32_t recv_timestamp_ts = (uint32_t) ts.tv_sec & 0x0000003F;
	//mask microseconds
	uint32_t recv_timestamp_us = (uint32_t) (ts.tv_nsec / 1000) & 0x000FFFFF;

	uint32_t orig_ack;
	uint32_t sent_timestamp_ts;
	uint32_t sent_timestamp_us;
	uint32_t rtt_us;

	char **macs;

	if (ip_hdr->ip_p == IPPROTO_TCP) {
		struct tcphdr *tcp = get_tcp_header(ip_hdr, len);
		assert(tcp);
		fs_add_uint64(fs, "sport", (uint64_t)ntohs(tcp->th_sport));
		fs_add_uint64(fs, "dport", (uint64_t)ntohs(tcp->th_dport));
		fs_add_uint64(fs, "seqnum", (uint64_t)ntohl(tcp->th_seq));
		fs_add_uint64(fs, "acknum", (uint64_t)ntohl(tcp->th_ack));
		fs_add_uint64(fs, "window", (uint64_t)ntohs(tcp->th_win));

		// parse sent time from response
		orig_ack = ((uint64_t)ntohl(tcp->th_seq));

		sent_timestamp_ts = (uint32_t) (orig_ack & 0x0000007E) >> 1;
		sent_timestamp_us = (uint32_t) orig_ack >> 12;

		rtt_us = (recv_timestamp_ts - sent_timestamp_ts) * 1000000
			+ (recv_timestamp_us - sent_timestamp_us);

		fs_add_uint64(fs, "sent_timestamp_ts", sent_timestamp_ts);
		fs_add_uint64(fs, "sent_timestamp_us", sent_timestamp_us);
		fs_add_uint64(fs, "recv_timestamp_ts", recv_timestamp_ts);
		fs_add_uint64(fs, "recv_timestamp_us", recv_timestamp_us);
		fs_add_uint64(fs, "rtt_us", rtt_us);
		if (__builtin_parity(orig_ack)) {
			log_debug("tcp_ackscan_multipath", "wrong parity in ack field");
			fs_add_null(fs, "eth_sent_payload_dst");
			fs_add_constchar(fs, "classification", "tcp-tampered");
			fs_add_bool(fs, "success", 0);
		} else {
			char *prefix = get_prefix_from_ip(ip_hdr->ip_src.s_addr);
			hashmap_get(hm, prefix, (any_t *) &macs);
			free(prefix);


			int num_macs = 0;
			while (macs[num_macs] != NULL) {
				++num_macs;
			}

			//select mac address from mac address list based on mac_index in ack num
			int pos = (int) (orig_ack & 0x00000F80) >> 7;

			char *dst_macStr = macs[pos];

			if (pos > (num_macs - 1)) {
				log_debug("tcp_ackscan_multipath",
					  "dst %s has no MAC address for index %i [ACK=0x%x, flags=0x%x]",
					  inet_ntoa(ip_hdr->ip_src), pos, orig_ack, tcp->th_flags);
				fs_add_null(fs, "eth_sent_payload_dst");
				fs_add_constchar(fs, "classification", "tcp-tampered");
				fs_add_bool(fs, "success", 0);
			} else {
				fs_add_string(fs, "eth_sent_payload_dst", dst_macStr, 0);
				if (tcp->th_flags & TH_RST) { // RST packet
					fs_add_constchar(fs, "classification", "rst");
				} else { // SYNACK packet
					fs_add_constchar(fs, "classification", "synack");
				}
				fs_add_bool(fs, "success", 1);
			}
		}
		fs_add_null_icmp(fs);

	} else if (ip_hdr->ip_p == IPPROTO_ICMP) {
		// tcp
		fs_add_null(fs, "sport");
		fs_add_null(fs, "dport");
		fs_add_null(fs, "seqnum");
		fs_add_null(fs, "acknum");
		fs_add_null(fs, "window");


		struct icmp *icmp = (struct icmp *)((char *)ip_hdr + 4 * ip_hdr->ip_hl);
		struct ip *ip_inner = (struct ip *)((char *)icmp + ICMP_HEADER_SIZE);
		size_t inner_packet_len = len - (4 * ip_hdr->ip_hl + ICMP_HEADER_SIZE);
		struct tcphdr *tcp = get_tcp_header(ip_inner, inner_packet_len);

		// parse sent time from the quoted IP packet in the ICMP response
		orig_ack = ntohl(tcp->th_seq);

		sent_timestamp_ts = (uint32_t) (orig_ack & 0x0000007E) >> 1;
		sent_timestamp_us = (uint32_t) orig_ack >> 12;

		rtt_us = (recv_timestamp_ts - sent_timestamp_ts) * 1000000
			 + (recv_timestamp_us - sent_timestamp_us);

		fs_add_uint64(fs, "sent_timestamp_ts", sent_timestamp_ts);
		fs_add_uint64(fs, "sent_timestamp_us", sent_timestamp_us);
		fs_add_uint64(fs, "recv_timestamp_ts", recv_timestamp_ts);
		fs_add_uint64(fs, "recv_timestamp_us", recv_timestamp_us);
		fs_add_uint64(fs, "rtt_us", rtt_us);

		char *prefix = get_prefix_from_ip(ip_inner->ip_dst.s_addr);
		hashmap_get(hm, prefix, (any_t *) &macs);
		free(prefix);

		int num_macs = 0;
		while (macs[num_macs] != NULL) {
			++num_macs;
		}

		//select mac address from mac address list based on mac_index in ack num
		int pos = (int) (orig_ack & 0x00000F80) >> 7;

		char *dst_macStr = macs[pos];



		if (pos > (num_macs - 1)){
			fs_add_null(fs, "eth_sent_payload_dst");
			log_debug("tcp_ackscan_multipath", "dst %s has no MAC address for index %i [ACK=0x%x, flags=0x%x]",
				  inet_ntoa(ip_inner->ip_dst), pos, orig_ack, tcp->th_flags);
			fs_add_constchar(fs, "classification", "icmp-tampered");
			fs_add_bool(fs, "success", 0);
		}else {
			fs_add_string(fs, "eth_sent_payload_dst", dst_macStr, 0);
			// global
			fs_add_constchar(fs, "classification", "icmp");
			fs_add_bool(fs, "success", 1);
		}
		// icmp
		fs_populate_icmp_from_iphdr(ip_hdr, len, fs);
	}
}

static fielddef_t fields[] = {
    {.name = "ether_shost",
             .type = "string",
	     .desc = "the ethernet source of the echo reply"},
    {.name = "ether_dhost",
             .type = "string",
	     .desc = "the ethernet destination of the echo reply"},
    {.name = "sport", .type = "int", .desc = "TCP source port"},
    {.name = "dport", .type = "int", .desc = "TCP destination port"},
    {.name = "seqnum", .type = "int", .desc = "TCP sequence number"},
    {.name = "acknum", .type = "int", .desc = "TCP acknowledgement number"},
    {.name = "window", .type = "int", .desc = "TCP window"},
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
    ICMP_FIELDSET_FIELDS
};

probe_module_t module_tcp_ackscan_multipath_rtt = {
    .name = "tcp_ackscan_multipath_rtt",
    .max_packet_length = ZMAP_TCP_SYNSCAN_PACKET_LEN,
    .pcap_filter = "(tcp && tcp[13] == 4) || icmp",
    .pcap_snaplen = 96,
    .port_args = 1,
    .global_initialize = &ackscan_multipath_global_initialize,
    .thread_initialize = &ackscan_init_perthread,
    .make_packet = &synscan_multipath_make_packet,
    .print_packet = &synscan_print_packet,
    .process_packet = &ackscan_multipath_process_packet,
    .validate_packet = &ackscan_multipath_validate_packet,
    .close = &synscan_global_cleanup,
    .helptext = "Probe module that sends a TCP ACK packet to a specific "
    	    "port over multiple egress interfaces. Possible"
    	    "classifications are: synack and rst. A SYN-ACK packet"
    	    "is considered a success and a reset packet "
    	    "is considered a failed response.",
    .output_type = OUTPUT_TYPE_STATIC,
    .fields = fields,
    .numfields = sizeof(fields) / sizeof(fields[0])};
